package engine

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/snapd-cloud/snapd/pkg/canonical"
	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"github.com/snapd-cloud/snapd/pkg/diagnosis"
	"github.com/snapd-cloud/snapd/pkg/escrow"
	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/provider"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// Domain error sentinel codes aligned with PRD §9.3 HTTP/gRPC error mappings.
var (
	// ErrInvalidRequest maps to HTTP 400 INVALID_REQUEST.
	ErrInvalidRequest = errors.New("INVALID_REQUEST")
	// ErrUnauthenticated maps to HTTP 401 UNAUTHENTICATED.
	ErrUnauthenticated = errors.New("UNAUTHENTICATED")
	// ErrScopeDenied maps to HTTP 403 SCOPE_DENIED.
	ErrScopeDenied = errors.New("SCOPE_DENIED")
	// ErrNotAvailable maps to HTTP 404 NOT_AVAILABLE.
	ErrNotAvailable = errors.New("NOT_AVAILABLE")
	// ErrKeyNotActive maps to HTTP 409 KEY_NOT_ACTIVE.
	ErrKeyNotActive = errors.New("KEY_NOT_ACTIVE")
	// ErrConflict maps to HTTP 409 CONFLICT.
	ErrConflict = errors.New("CONFLICT")
)

// Clock supplies the current time so anti-replay and 24h rotation grace windows are deterministically testable.
type Clock func() time.Time

type callerIPContextKey struct{}

// WithCallerIP attaches the remote client IP address to ctx for optional runtime host policy checks.
//
// Purpose: Propagates caller network identity into Engine runtime hooks without coupling Engine to net/http.
// Inputs: ctx (parent context), ip (normalized IP string).
// Outputs: Derived context carrying caller IP.
func WithCallerIP(ctx context.Context, ip string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, callerIPContextKey{}, strings.TrimSpace(ip))
}

// CallerIPFromContext extracts the remote client IP address attached via WithCallerIP, or "" if absent.
//
// Purpose: Reads caller network identity inside Engine runtime authorization and telemetry hooks.
// Inputs: ctx (request context).
// Outputs: Trimmed IP string, or empty string.
func CallerIPFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ip, _ := ctx.Value(callerIPContextKey{}).(string)
	return ip
}

// RuntimeCallContext describes an authenticated runtime Sign or Verify call passed to an optional host RuntimeHook.
type RuntimeCallContext struct {
	TenantID    string
	AppKeyID    string
	KeyPrefix   string
	Environment string
	Connection  string
	Direction   string
	Operation   string
	CallerIP    string
}

// RuntimeHook allows an embedding host application to enforce runtime policies and observe completed cryptographic calls.
type RuntimeHook interface {
	AuthorizeRuntime(ctx context.Context, call RuntimeCallContext) error
	RecordRuntime(ctx context.Context, call RuntimeCallContext, requestID string, succeeded bool)
}

// Config wires PostgreSQL storage, KMS Envelope provider, optional filesystem preset catalog, optional RuntimeHook, and clock into Engine.
type Config struct {
	Store   *store.PostgresStore
	Vault   provider.EnvelopeProvider
	Catalog *preset.Catalog
	Hook    RuntimeHook
	Now     Clock
	// GraceDefault returns the rotation grace window (hours) used when a credential has no override for an
	// environment. Nil means 24 hours for both environments. Results are clamped to 0..store.MaxGraceHours.
	GraceDefault func(ctx context.Context, environment string) int
	// Escrow is the outer escrow-KEK layer (SNAP_ESCROW_KEK). Nil disables seal-on-write and export.
	Escrow escrow.Wrapper
	// BundleSigner signs export bundle manifests (local key or KMS). Nil disables export.
	BundleSigner escrow.Signer
}

// Engine coordinates headless SNAP BI 4-leg runtime cryptography, key rotation grace windows, and preset contributions.
type Engine struct {
	store   *store.PostgresStore
	vault   provider.EnvelopeProvider
	catalog *preset.Catalog
	hook    RuntimeHook
	now     Clock
	accel   *runtimeAccelerator

	graceDefault func(ctx context.Context, environment string) int
	escrow       escrow.Wrapper
	signer       escrow.Signer
}

// New constructs a headless SNAP cryptographic Engine.
//
// Purpose: Initializes runtime signing, verification, key lifecycle, and bank preset contribution services.
// Inputs: cfg (Config containing non-nil Store and Vault).
// Outputs: *Engine instance, or error if required dependencies are missing.
func New(cfg Config) (*Engine, error) {
	if cfg.Store == nil || cfg.Vault == nil {
		return nil, errors.New("engine: Store and Vault are required")
	}
	clock := cfg.Now
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Engine{
		store:   cfg.Store,
		vault:   cfg.Vault,
		catalog: cfg.Catalog,
		hook:    cfg.Hook,
		now:     clock,
		accel:   newRuntimeAccelerator(cfg.Store),
		escrow:  cfg.Escrow,
		signer:  cfg.BundleSigner,

		graceDefault: cfg.GraceDefault,
	}, nil
}

// InvalidateRuntimeCache flushes short-TTL runtime metadata caches after external or control-plane envelope updates.
//
// Purpose: Ensures immediate cache coherence when an embedding host re-wraps envelopes or mutates partner endpoints directly.
// Inputs: None.
// Outputs: None.
func (e *Engine) InvalidateRuntimeCache() {
	if e != nil && e.accel != nil {
		e.accel.invalidateAll()
	}
}

// Store returns the underlying PostgreSQL metadata store configured on Engine.
//
// Purpose: Enables embedding control planes to query non-secret connection endpoints and key fingerprints.
// Inputs: None.
// Outputs: *store.PostgresStore instance.
func (e *Engine) Store() *store.PostgresStore {
	return e.store
}

// Vault returns the configured KMS EnvelopeProvider used by Engine.
//
// Purpose: Allows embedding control planes to seal extension secrets under the same immutable KMS Vault provider.
// Inputs: None.
// Outputs: provider.EnvelopeProvider instance.
func (e *Engine) Vault() provider.EnvelopeProvider {
	return e.vault
}

// HealthStatus aggregates PostgreSQL and KMS Vault readiness (`KMS SEALED`) for `/healthz` and `/v1/health`.
type HealthStatus struct {
	Status   string                `json:"status"`
	Database string                `json:"database"`
	KMS      provider.HealthStatus `json:"kms"`
}

// Health verifies both PostgreSQL reachability and KMS Vault envelope seal health in fail-closed mode.
//
// Purpose: Prevents serving traffic if either metadata storage or the KMS Master Key is unhealthy.
// Inputs: ctx (request context).
// Outputs: HealthStatus on success, or error if DB or KMS probe fails.
func (e *Engine) Health(ctx context.Context) (HealthStatus, error) {
	if err := e.store.Ping(ctx); err != nil {
		return HealthStatus{}, fmt.Errorf("database unhealthy: %w", err)
	}
	kmsHealth, err := e.vault.Health(ctx)
	if err != nil {
		return HealthStatus{}, fmt.Errorf("kms unhealthy: %w", err)
	}
	return HealthStatus{
		Status:   "ok",
		Database: "connected",
		KMS:      kmsHealth,
	}, nil
}

// SyncCatalogToStore loads all `.yaml` presets from the configured filesystem Catalog into PostgreSQL idempotently.
//
// Purpose: Seeds community presets (`presets/banks/*`) into PostgreSQL at daemon startup.
// Inputs: ctx (startup context).
// Outputs: Number of synchronized presets, or error if any preset fails validation/SQL upsert.
func (e *Engine) SyncCatalogToStore(ctx context.Context) (int, error) {
	if e.catalog == nil {
		return 0, nil
	}
	presets, err := e.catalog.List(preset.ListFilter{})
	if err != nil {
		return 0, err
	}
	for _, p := range presets {
		if _, err := e.store.UpsertPreset(ctx, p); err != nil {
			return 0, err
		}
	}
	return len(presets), nil
}

// ContributePreset validates, verifies golden vectors, and saves a new bank preset contribution to DB (and Catalog if configured).
//
// Purpose: Lets open-source users add a new bank, payment method, or spec version with full provenance metadata.
// Inputs: ctx (request context), p (preset.BankPreset), actor (contributor identifier for audit log).
// Outputs: Persisted store.PresetRecord, or ErrInvalidRequest / ErrConflict.
func (e *Engine) ContributePreset(ctx context.Context, p preset.BankPreset, actor string) (store.PresetRecord, error) {
	if p.Metadata.LastChanged == "" {
		p.Metadata.LastChanged = e.now().UTC().Format(time.RFC3339)
	}
	if err := preset.VerifyVectors(p); err != nil {
		return store.PresetRecord{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	rec, err := e.store.CreatePreset(ctx, p)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return store.PresetRecord{}, fmt.Errorf("%w: preset %s already exists", ErrConflict, p.ID())
		}
		return store.PresetRecord{}, err
	}
	if e.catalog != nil && store.TenantFromContext(ctx) == store.DefaultTenantID {
		_, _ = e.catalog.Add(p)
	}
	_ = e.store.AppendAuditEvent(ctx, store.AuditEventRecord{
		OccurredAt:      e.now(),
		Actor:           cmp.Or(strings.TrimSpace(actor), "contributor"),
		Action:          "PRESET_CONTRIBUTED",
		ConnectionAlias: p.ID(),
		Environment:     "catalog",
		Direction:       "CATALOG",
		MethodPath:      p.ID(),
		Result:          "OK",
		ReasonCode:      diagnosis.ReasonOK,
	})
	return rec, nil
}

// EditPresetContribution applies edits to an existing bank preset version, bumps lastChanged, and re-verifies golden vectors.
//
// Purpose: Allows editing preset description, provenance source, wire rules, or snapd_verified status without mutating active connection snapshots.
// Inputs: ctx (request context), slug, paymentMethod, version (coordinates), patch (preset.EditPatch), actor (editor identifier).
// Outputs: Updated store.PresetRecord, or ErrNotAvailable / ErrInvalidRequest.
func (e *Engine) EditPresetContribution(
	ctx context.Context,
	slug, paymentMethod, version string,
	patch preset.EditPatch,
	actor string,
) (store.PresetRecord, error) {
	existingRec, err := e.store.GetPreset(ctx, slug, paymentMethod, version)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.PresetRecord{}, fmt.Errorf("%w: preset %s/%s@%s", ErrNotAvailable, slug, paymentMethod, version)
		}
		return store.PresetRecord{}, err
	}
	if strings.TrimSpace(patch.LatestChanges) == "" {
		return store.PresetRecord{}, fmt.Errorf("%w: latestChanges is required when editing a preset", ErrInvalidRequest)
	}

	current, err := preset.ParseYAML([]byte(existingRec.SchemaYAML))
	if err != nil {
		return store.PresetRecord{}, err
	}

	next := current
	if patch.Replacement != nil {
		next = *patch.Replacement
		next.Metadata.Slug = current.Metadata.Slug
		next.Metadata.PaymentMethod = current.Metadata.PaymentMethod
		next.Metadata.Version = current.Metadata.Version
		if len(next.Metadata.Changelog) == 0 {
			next.Metadata.Changelog = slices.Clone(current.Metadata.Changelog)
		}
	}
	if patch.BankName != nil {
		next.Metadata.BankName = strings.TrimSpace(*patch.BankName)
	}
	if patch.Description != nil {
		next.Metadata.Description = strings.TrimSpace(*patch.Description)
	}
	if patch.Status != nil {
		next.Metadata.Status = strings.TrimSpace(*patch.Status)
	}
	if patch.Source != nil {
		next.Metadata.Source = *patch.Source
	}

	ts := e.now().UTC().Format(time.RFC3339)
	next.Metadata.LastChanged = ts
	next.Metadata.LatestChanges = strings.TrimSpace(patch.LatestChanges)
	next.Metadata.Changelog = append(slices.Clone(next.Metadata.Changelog), preset.ChangelogEntry{
		Date:    ts,
		Author:  cmp.Or(strings.TrimSpace(patch.Author), strings.TrimSpace(actor)),
		Summary: next.Metadata.LatestChanges,
	})

	if err := preset.VerifyVectors(next); err != nil {
		return store.PresetRecord{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}

	updatedRec, err := e.store.UpdatePreset(ctx, next)
	if err != nil {
		return store.PresetRecord{}, err
	}
	if e.catalog != nil && store.TenantFromContext(ctx) == store.DefaultTenantID {
		patch.Now = e.now()
		_, _ = e.catalog.Edit(slug, paymentMethod, version, patch)
	}
	_ = e.store.AppendAuditEvent(ctx, store.AuditEventRecord{
		OccurredAt:      e.now(),
		Actor:           cmp.Or(strings.TrimSpace(actor), "contributor"),
		Action:          "PRESET_EDITED",
		ConnectionAlias: next.ID(),
		Environment:     "catalog",
		Direction:       "CATALOG",
		MethodPath:      next.ID(),
		Result:          "OK",
		ReasonCode:      diagnosis.ReasonOK,
	})
	return updatedRec, nil
}

// ListPresets lists bank presets in PostgreSQL matching optional bank slug, payment method, and status filters.
//
// Purpose: Exposes multi-version, multi-payment-method preset discovery to API and CLI callers.
// Inputs: ctx (request context), filter (preset.ListFilter).
// Outputs: []store.PresetRecord slice, or error.
func (e *Engine) ListPresets(ctx context.Context, filter preset.ListFilter) ([]store.PresetRecord, error) {
	return e.store.ListPresets(ctx, filter)
}

// GetPreset retrieves a single bank preset record by (slug, paymentMethod, version).
//
// Purpose: Inspects full preset metadata, provenance, verification status, and YAML definition.
// Inputs: ctx (request context), slug, paymentMethod, version.
// Outputs: store.PresetRecord, or ErrNotAvailable.
func (e *Engine) GetPreset(ctx context.Context, slug, paymentMethod, version string) (store.PresetRecord, error) {
	rec, err := e.store.GetPreset(ctx, slug, paymentMethod, version)
	if errors.Is(err, store.ErrNotFound) {
		return store.PresetRecord{}, fmt.Errorf("%w: preset %s/%s@%s", ErrNotAvailable, slug, paymentMethod, version)
	}
	return rec, err
}

// CreateConnectionRequest holds parameters for registering a bank connection bound to a specific preset version.
// Credential names the shared bank credential to sign with; when empty a credential named after the alias is created.
type CreateConnectionRequest struct {
	Alias               string `json:"alias"`
	BankSlug            string `json:"bankSlug"`
	PaymentMethod       string `json:"paymentMethod"`
	PresetVersion       string `json:"presetVersion"`
	Credential          string `json:"credential,omitempty"`
	AntiReplayWindowSec int    `json:"antiReplayWindowSec,omitzero"`
}

// CreateConnection snapshots an immutable SHA-256-locked bank preset version into a new dual-environment connection.
//
// Purpose: Implements Step 1 onboarding (`FR-01` & `FR-03`) isolating active connections from future preset PR edits,
// and binds the connection to a shared bank credential so several services of one bank reuse one set of keys.
// Inputs: ctx (request context), req (CreateConnectionRequest).
// Outputs: store.ConnectionRecord, or ErrInvalidRequest / ErrNotAvailable / ErrConflict.
func (e *Engine) CreateConnection(ctx context.Context, req CreateConnectionRequest) (store.ConnectionRecord, error) {
	alias := strings.ToLower(strings.TrimSpace(req.Alias))
	if alias == "" {
		return store.ConnectionRecord{}, fmt.Errorf("%w: connection alias is required", ErrInvalidRequest)
	}
	presetRec, err := e.GetPreset(ctx, req.BankSlug, req.PaymentMethod, req.PresetVersion)
	if err != nil {
		return store.ConnectionRecord{}, err
	}
	if _, err := e.store.GetConnectionByAlias(ctx, alias); err == nil {
		return store.ConnectionRecord{}, fmt.Errorf("%w: connection alias %q already exists", ErrConflict, alias)
	}

	var cred store.BankCredentialRecord
	if name := strings.TrimSpace(req.Credential); name != "" {
		if cred, err = e.credentialByName(ctx, name); err != nil {
			return store.ConnectionRecord{}, err
		}
		if cred.BankSlug != presetRec.Slug {
			return store.ConnectionRecord{}, fmt.Errorf("%w: credential %q belongs to bank %q, not %q", ErrInvalidRequest, cred.Name, cred.BankSlug, presetRec.Slug)
		}
	} else {
		cred, err = e.store.CreateCredential(ctx, store.BankCredentialRecord{Name: alias, BankSlug: presetRec.Slug, BankName: presetRec.BankName})
		if errors.Is(err, store.ErrConflict) {
			return store.ConnectionRecord{}, fmt.Errorf("%w: credential %q already exists, pass it as credential to share it", ErrConflict, alias)
		}
		if err != nil {
			return store.ConnectionRecord{}, err
		}
	}

	sandboxStatus := store.StatusUnconfigured
	if active, ok, err := e.activeVersion(ctx, cred.ID, store.EnvSandbox); err != nil {
		return store.ConnectionRecord{}, err
	} else if ok && active.OutboundClientKey != "" {
		sandboxStatus = store.StatusActive
	}

	conn, err := e.store.CreateConnection(ctx, store.ConnectionRecord{
		Alias:               alias,
		CredentialID:        cred.ID,
		BankSlug:            presetRec.Slug,
		BankName:            presetRec.BankName,
		PaymentMethod:       presetRec.PaymentMethod,
		PresetVersion:       presetRec.Version,
		ProfileYAMLSnapshot: presetRec.SchemaYAML,
		ProfileHashSHA256:   presetRec.SchemaHash,
		SandboxStatus:       sandboxStatus,
		AntiReplayWindowSec: cmp.Or(req.AntiReplayWindowSec, 300),
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return store.ConnectionRecord{}, fmt.Errorf("%w: connection alias %q already exists", ErrConflict, alias)
		}
		return store.ConnectionRecord{}, err
	}
	e.accel.invalidateAll()
	return conn, nil
}

// ListConnections returns all registered bank connections with their Sandbox and Production statuses.
//
// Purpose: Supports connection inventory inspection.
// Inputs: ctx (request context).
// Outputs: []store.ConnectionRecord slice, or error.
func (e *Engine) ListConnections(ctx context.Context) ([]store.ConnectionRecord, error) {
	return e.store.ListConnections(ctx)
}

// ConfigureEnvironmentRequest carries 2-way credentials for either `sandbox` or `production` of a bank credential.
// Empty fields keep their current value. A non-empty value for an identifier or key that is already set rotates it.
type ConfigureEnvironmentRequest struct {
	OutboundBaseURL       string `json:"outboundBaseUrl"`
	OutboundClientKey     string `json:"outboundClientKey"`
	OutboundPartnerID     string `json:"outboundPartnerId"`
	PartnerCode           string `json:"partnerCode,omitempty"`
	OutboundClientSecret  string `json:"outboundClientSecret,omitempty"`
	BankPublicKeyPEM      string `json:"bankPublicKeyPem,omitempty"`
	InboundClientKey      string `json:"inboundClientKey"`
	InboundPartnerID      string `json:"inboundPartnerId,omitempty"`
	InboundCallbackSecret string `json:"inboundCallbackSecret,omitempty"`
	GenerateOutboundRSA   bool   `json:"generateOutboundRsa,omitzero"`
	// EscrowOutboundRSA generates the RSA key in Escrow mode (sealed to the Recovery Key); fixed for the key's life.
	EscrowOutboundRSA bool   `json:"escrowOutboundRsa,omitzero"`
	RSABits           int    `json:"rsaBits,omitzero"`
	Actor             string `json:"actor,omitempty"`
}

// ConfigureEnvironmentResult summarizes non-secret versions and public key metadata provisioned for an environment tab.
type ConfigureEnvironmentResult struct {
	Credential             string `json:"credential"`
	Environment            string `json:"environment"`
	CredentialVersion      int    `json:"credentialVersion"`
	Rotated                bool   `json:"rotated"`
	GraceHours             int    `json:"graceHours,omitzero"`
	OutboundRSAVersion     int    `json:"outboundRsaVersion,omitzero"`
	OutboundRSAPublicPEM   string `json:"outboundRsaPublicPem,omitempty"`
	OutboundRSAFingerprint string `json:"outboundRsaFingerprint,omitempty"`
	OutboundHMACVersion    int    `json:"outboundHmacVersion,omitzero"`
	InboundBankRSAVersion  int    `json:"inboundBankRsaVersion,omitzero"`
	InboundBankFingerprint string `json:"inboundBankFingerprint,omitempty"`
	InboundCallbackVersion int    `json:"inboundCallbackVersion,omitzero"`
}

// Purpose: Keep public exports atomic when ZIP creation fails.
// Inputs: Connection metadata, stored PEM and parsed public key.
// Outputs: Public material and archive together, or empty values on failure.
func publicBundle(alias, environment, pem string, pub *rsa.PublicKey) (string, string, []byte, error) {
	zipBytes, fp, err := snapcrypto.BuildPublicKeyBundleZIP(alias, environment, pub)
	if err != nil {
		return "", "", nil, err
	}
	return pem, fp, zipBytes, nil
}

// SetConnectionPaused toggles emergency freeze (`PAUSED` vs `ACTIVE`) on a bank connection (`FR-15`).
//
// Purpose: Immediately blocks all sign/verify runtime traffic for a paused connection in fail-closed mode.
// Inputs: ctx (request context), alias (connection alias), paused (true to pause, false to resume), actor.
// Outputs: nil on success, or ErrNotAvailable.
func (e *Engine) SetConnectionPaused(ctx context.Context, alias string, paused bool, actor string) error {
	status := store.StatusActive
	action := "CONNECTION_RESUMED"
	if paused {
		status = store.StatusPaused
		action = "CONNECTION_PAUSED"
	}
	if err := e.store.UpdateConnectionStatus(ctx, alias, status); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotAvailable
		}
		return err
	}
	e.accel.invalidateAll()
	_ = e.store.AppendAuditEvent(ctx, store.AuditEventRecord{
		OccurredAt:      e.now(),
		Actor:           cmp.Or(strings.TrimSpace(actor), "admin"),
		Action:          action,
		ConnectionAlias: alias,
		Environment:     "all",
		Direction:       "ADMIN",
		MethodPath:      alias,
		Result:          "OK",
		ReasonCode:      diagnosis.ReasonOK,
	})
	return nil
}

// IssueAppAPIKeyRequest specifies scope and environment for creating a new `snap_test_...` or `snap_live_...` key.
type IssueAppAPIKeyRequest struct {
	Name               string   `json:"name"`
	Environment        string   `json:"environment"`
	AllowedConnections []string `json:"allowedConnections,omitempty"`
	AllowedDirections  []string `json:"allowedDirections,omitempty"`
	// Actor is recorded as the key's creator ("admin" when empty). The embedding service sets it; a request body cannot.
	Actor string `json:"-"`
}

// IssuedAppAPIKeyResult contains the one-time raw Bearer key (never persisted in DB) alongside its metadata record.
type IssuedAppAPIKeyResult struct {
	PlaintextKey string                `json:"plaintextKey"`
	Record       store.AppAPIKeyRecord `json:"record"`
}

// IssueAppAPIKey generates a high-entropy `snap_test_...` or `snap_live_...` key and stores only its SHA-256 hash.
//
// Purpose: Implements `FR-10` Scoped App API Keys enabling zero-code switching between Sandbox and Production.
// Inputs: ctx (request context), req (IssueAppAPIKeyRequest).
// Outputs: IssuedAppAPIKeyResult exposing PlaintextKey once, or ErrInvalidRequest.
func (e *Engine) IssueAppAPIKey(ctx context.Context, req IssueAppAPIKeyRequest) (IssuedAppAPIKeyResult, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return IssuedAppAPIKeyResult{}, fmt.Errorf("%w: app key name is required", ErrInvalidRequest)
	}
	var envPrefix string
	switch req.Environment {
	case store.EnvSandbox:
		envPrefix = "snap_test_"
	case store.EnvProduction:
		envPrefix = "snap_live_"
	default:
		return IssuedAppAPIKeyResult{}, fmt.Errorf("%w: environment must be sandbox or production", ErrInvalidRequest)
	}

	entropy := make([]byte, 24)
	rand.Read(entropy)
	rawKey := envPrefix + hex.EncodeToString(entropy)
	sum := sha256.Sum256([]byte(rawKey))
	hashHex := hex.EncodeToString(sum[:])

	rec, err := e.store.CreateAppAPIKey(ctx, store.AppAPIKeyRecord{
		Name:               name,
		KeyPrefix:          rawKey[:len(envPrefix)+8],
		KeyHashSHA256:      hashHex,
		Environment:        req.Environment,
		AllowedConnections: req.AllowedConnections,
		AllowedDirections:  req.AllowedDirections,
		CreatedBy:          cmp.Or(strings.TrimSpace(req.Actor), "admin"),
	})
	if err != nil {
		return IssuedAppAPIKeyResult{}, err
	}
	return IssuedAppAPIKeyResult{
		PlaintextKey: rawKey,
		Record:       rec,
	}, nil
}

// ListAppAPIKeys lists all Scoped App API Keys (prefixes and scope metadata only).
//
// Purpose: Supports administrative inspection of active and revoked workload keys.
// Inputs: ctx (request context).
// Outputs: []store.AppAPIKeyRecord, or error.
func (e *Engine) ListAppAPIKeys(ctx context.Context) ([]store.AppAPIKeyRecord, error) {
	return e.store.ListAppAPIKeys(ctx)
}

// RevokeAppAPIKey revokes a Scoped App API Key immediately so subsequent runtime requests fail closed.
//
// Purpose: Implements `Revoke Key` (`FR-15`).
// Inputs: ctx (request context), id (UUID of App API Key).
// Outputs: nil on success, or ErrNotAvailable.
func (e *Engine) RevokeAppAPIKey(ctx context.Context, id string) error {
	if err := e.store.RevokeAppAPIKey(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotAvailable
		}
		return err
	}
	e.accel.invalidateAll()
	return nil
}

// SetAntiReplayWindow sets how old an inbound X-TIMESTAMP may be on every connection of the tenant.
//
// Purpose: A host with one policy for the whole workspace changes it for existing connections too.
// Inputs: ctx (tenant context), seconds (at least 1).
// Outputs: nil, or ErrInvalidRequest.
func (e *Engine) SetAntiReplayWindow(ctx context.Context, seconds int) error {
	if seconds < 1 {
		return fmt.Errorf("%w: the anti-replay window must be at least 1 second", ErrInvalidRequest)
	}
	if err := e.store.SetAntiReplayWindow(ctx, seconds); err != nil {
		return err
	}
	e.accel.invalidateAll()
	return nil
}

// ListActivityLogs retrieves recent redacted (`0 SECRET LOGGED`) cryptographic and administrative activity logs.
//
// Purpose: Powers activity and mismatch diagnosis inspection (`FR-18`).
// Inputs: ctx (request context), connectionAlias (optional filter), limit (max records).
// Outputs: []store.AuditEventRecord, or error.
func (e *Engine) ListActivityLogs(ctx context.Context, connectionAlias string, limit int) ([]store.AuditEventRecord, error) {
	return e.store.ListAuditEvents(ctx, connectionAlias, limit)
}

// QueryActivityLogs retrieves one page of the activity log, optionally only administrative changes.
//
// Purpose: Lets a busy tenant read who changed what without paging through every sign and verify.
// Inputs: ctx (tenant context), q (filter, cursor and page size).
// Outputs: []store.AuditEventRecord, newest first, or error.
func (e *Engine) QueryActivityLogs(ctx context.Context, q store.AuditQuery) ([]store.AuditEventRecord, error) {
	return e.store.QueryAuditEvents(ctx, q)
}

// SignedOutboundResponse returns the resolved Bank URL and complete SNAP BI headers ready to send over HTTPS.
type SignedOutboundResponse struct {
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Algorithm   string            `json:"algorithm"`
	Environment string            `json:"environment"`
	KeyVersion  int               `json:"keyVersion"`
	RequestID   string            `json:"requestId"`
}

// Purpose: Signs the matched B2B route and records the token operation.
// Inputs: Authorized tenant context, resolved records, pinned preset, matched path, timestamp and start time.
// Outputs: Signed bank request or a validation, signing or audit error.
func (e *Engine) signResolvedB2B(ctx context.Context, apiKey store.AppAPIKeyRecord, conn store.ConnectionRecord, ver store.CredentialVersionRecord, profile preset.BankPreset, targetPath, timestamp string, start time.Time) (SignedOutboundResponse, error) {
	leg := profile.Legs.OutboundB2BToken
	ts := cmp.Or(strings.TrimSpace(timestamp), formatWIBTimestamp(e.now()))
	if _, err := canonical.ParseAndValidateTimestamp(ts, time.Time{}, 0); err != nil {
		return SignedOutboundResponse{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}

	sts, _, err := canonical.BuildStringToSign(profile.CanonicalSpecForLeg(leg), canonical.Input{
		Method:      "POST",
		RelativeURL: targetPath,
		ClientKey:   ver.OutboundClientKey,
		Timestamp:   ts,
	})
	if err != nil {
		return SignedOutboundResponse{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}

	kv, ok := ver.Key(store.KeyRoleOutboundRSA)
	if !ok {
		return SignedOutboundResponse{}, fmt.Errorf("%w: outbound RSA key not provisioned", ErrKeyNotActive)
	}

	aad := provider.ScopeAADForTenant(conn.TenantID, conn.CredentialName, apiKey.Environment, store.DirectionOutbound, store.KeyRoleOutboundRSA)
	sigBytes, err := e.signRSAMemoized(ctx, kv, aad, sha256.Sum256(sts))
	if err != nil {
		return SignedOutboundResponse{}, err
	}
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)

	if err := e.accel.commitAuditEvent(ctx, store.AuditEventRecord{
		OccurredAt:      e.now(),
		AppAPIKeyID:     new(apiKey.ID),
		Actor:           "appkey:" + apiKey.Name,
		Action:          "OUTBOUND_SIGN_B2B",
		ConnectionAlias: conn.Alias,
		Environment:     apiKey.Environment,
		Direction:       store.DirectionOutbound,
		MethodPath:      "POST " + stripQuery(targetPath),
		KeyVersion:      ver.Version,
		Result:          "OK",
		ReasonCode:      diagnosis.ReasonOK,
		LatencyMs:       max(e.now().Sub(start).Milliseconds(), 0),
	}); err != nil {
		return SignedOutboundResponse{}, err
	}

	headers := map[string]string{
		profile.WireRules.Headers.Timestamp:    ts,
		profile.WireRules.Headers.B2BClientKey: ver.OutboundClientKey,
		profile.WireRules.Headers.Signature:    sigB64,
		"Content-Type":                         "application/json",
	}

	reqID := "req-" + uuid.NewV7().String()
	if e.hook != nil {
		e.hook.RecordRuntime(ctx, RuntimeCallContext{
			TenantID:    apiKey.TenantID,
			AppKeyID:    apiKey.ID,
			KeyPrefix:   apiKey.KeyPrefix,
			Environment: apiKey.Environment,
			Connection:  conn.Alias,
			Direction:   store.DirectionOutbound,
			Operation:   "OUTBOUND_SIGN_B2B",
			CallerIP:    CallerIPFromContext(ctx),
		}, reqID, true)
	}

	return SignedOutboundResponse{
		URL:         outboundBaseURL(conn, ver, apiKey.Environment) + targetPath,
		Headers:     headers,
		Algorithm:   leg.Algorithm,
		Environment: apiKey.Environment,
		KeyVersion:  ver.Version,
		RequestID:   reqID,
	}, nil
}

// signRSAMemoized signs digest with the RSA key version kv, sharing the result with identical concurrent or
// same-second requests.
//
// Purpose: RSA-2048 signing is ~85% of a leg-1 request; PKCS#1 v1.5 is deterministic, so repeating it for the same
// key version, scope and StringToSign is pure waste. A rotated key has a new version id and never hits old entries.
// Inputs: ctx (request context), kv (active key version), aad (scope AAD), digest (SHA-256 of the StringToSign).
// Outputs: Raw signature bytes, or the vault error.
func (e *Engine) signRSAMemoized(ctx context.Context, kv store.KeyVersionRecord, aad []byte, digest [32]byte) ([]byte, error) {
	key := rsaMemoKey{keyVersionID: kv.ID, aad: string(aad), digest: digest}
	return e.accel.rsaSigs.sign(ctx, key, e.now(), func() ([]byte, error) {
		return e.vault.SignRSAEnvelope(ctx, aad, kv.EncryptedEnvelope, digest)
	})
}

// SignOutboundRequest selects a B2B or service route by method and path.
type SignOutboundRequest struct {
	Connection  string            `json:"connection"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	AccessToken string            `json:"accessToken,omitempty"`
	Timestamp   string            `json:"timestamp,omitempty"`
	Body        string            `json:"body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
}

// SignOutbound resolves Sandbox/Production from rawAPIKey and signs a B2B or service request to the Bank.
//
// Purpose: Implements Legs 1 and 2 (`POST /v1/sign/outbound`) enabling 0-code Sandbox -> Production cutover via `SNAP_API_KEY`.
// Inputs: ctx (request context), rawAPIKey (Bearer `snap_test_...` or `snap_live_...`), req (SignOutboundRequest).
// Outputs: SignedOutboundResponse with full Bank URL and SNAP headers, or domain error.
func (e *Engine) SignOutbound(ctx context.Context, rawAPIKey string, req SignOutboundRequest) (SignedOutboundResponse, error) {
	start := e.now()
	method := cmp.Or(strings.ToUpper(strings.TrimSpace(req.Method)), "POST")
	targetPath := strings.TrimSpace(req.Path)
	isB2B := func(legs preset.PresetLegs) bool {
		return method == "POST" && legs.OutboundB2BToken != nil && matchesAllowedRoute(method, targetPath, legs.OutboundB2BToken.Paths)
	}
	ctx, apiKey, conn, profile, err := e.authorizeAndResolve(ctx, rawAPIKey, req.Connection, store.DirectionOutbound, func(legs preset.PresetLegs) string {
		if isB2B(legs) {
			return "OUTBOUND_SIGN_B2B"
		}
		return "OUTBOUND_SIGN_SERVICE"
	})
	if err != nil {
		return SignedOutboundResponse{}, err
	}
	ver, ok, err := e.activeVersionCached(ctx, conn.CredentialID, apiKey.Environment, start)
	if err != nil {
		return SignedOutboundResponse{}, err
	}
	if !ok || ver.OutboundClientKey == "" || outboundBaseURL(conn, ver, apiKey.Environment) == "" {
		return SignedOutboundResponse{}, fmt.Errorf("%w: credential %q has no outbound %s configuration", ErrKeyNotActive, conn.CredentialName, apiKey.Environment)
	}

	leg := profile.Legs.OutboundService
	isService := leg != nil && matchesAllowedRoute(method, targetPath, leg.Paths)
	if isB2B(profile.Legs) {
		if isService {
			return SignedOutboundResponse{}, fmt.Errorf("%w: ambiguous outbound route", ErrScopeDenied)
		}
		if req.AccessToken != "" || req.Body != "" || len(req.Headers) != 0 {
			return SignedOutboundResponse{}, fmt.Errorf("%w: B2B signing only accepts connection, method, path and timestamp", ErrInvalidRequest)
		}
		return e.signResolvedB2B(ctx, apiKey, conn, ver, profile, targetPath, req.Timestamp, start)
	}
	if leg == nil {
		return SignedOutboundResponse{}, fmt.Errorf("%w: preset has no outboundService leg", ErrInvalidRequest)
	}
	if !isService {
		return SignedOutboundResponse{}, fmt.Errorf("%w: route is not allowlisted for outbound signing", ErrScopeDenied)
	}

	ts := cmp.Or(strings.TrimSpace(req.Timestamp), formatWIBTimestamp(e.now()))
	if _, err := canonical.ParseAndValidateTimestamp(ts, time.Time{}, 0); err != nil {
		return SignedOutboundResponse{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}

	mergedHeaders := maps.Clone(req.Headers)
	if mergedHeaders == nil {
		mergedHeaders = make(map[string]string)
	}
	mergedHeaders[profile.WireRules.Headers.ServicePartnerID] = ver.OutboundPartnerID

	sts, _, err := canonical.BuildStringToSign(profile.CanonicalSpecForLeg(leg), canonical.Input{
		Method:      method,
		RelativeURL: targetPath,
		AccessToken: req.AccessToken,
		ClientKey:   ver.OutboundClientKey,
		Timestamp:   ts,
		Body:        []byte(req.Body),
		Headers:     mergedHeaders,
	})
	if err != nil {
		return SignedOutboundResponse{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}

	var (
		sigB64     string
		keyVersion int
	)
	switch leg.Algorithm {
	case preset.AlgorithmHMACSHA512:
		kv, ok := ver.Key(store.KeyRoleOutboundHMAC)
		if !ok {
			return SignedOutboundResponse{}, fmt.Errorf("%w: outbound HMAC secret not provisioned", ErrKeyNotActive)
		}
		aad := provider.ScopeAADForTenant(conn.TenantID, conn.CredentialName, apiKey.Environment, store.DirectionOutbound, store.KeyRoleOutboundHMAC)
		sigB64, err = e.vault.SignHMACEnvelopeBase64(ctx, aad, kv.EncryptedEnvelope, sts)
		if err != nil {
			return SignedOutboundResponse{}, err
		}
		keyVersion = ver.Version

	case preset.AlgorithmRSASHA256PKCS1V15:
		kv, ok := ver.Key(store.KeyRoleOutboundRSA)
		if !ok {
			return SignedOutboundResponse{}, fmt.Errorf("%w: outbound RSA key not provisioned", ErrKeyNotActive)
		}
		aad := provider.ScopeAADForTenant(conn.TenantID, conn.CredentialName, apiKey.Environment, store.DirectionOutbound, store.KeyRoleOutboundRSA)
		rawSig, signErr := e.signRSAMemoized(ctx, kv, aad, sha256.Sum256(sts))
		if signErr != nil {
			return SignedOutboundResponse{}, signErr
		}
		sigB64 = base64.StdEncoding.EncodeToString(rawSig)
		keyVersion = ver.Version
	default:
		return SignedOutboundResponse{}, fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidRequest, leg.Algorithm)
	}

	if err := e.accel.commitAuditEvent(ctx, store.AuditEventRecord{
		OccurredAt:      e.now(),
		AppAPIKeyID:     new(apiKey.ID),
		Actor:           "appkey:" + apiKey.Name,
		Action:          "OUTBOUND_SIGN_SERVICE",
		ConnectionAlias: conn.Alias,
		Environment:     apiKey.Environment,
		Direction:       store.DirectionOutbound,
		MethodPath:      method + " " + stripQuery(targetPath),
		KeyVersion:      keyVersion,
		Result:          "OK",
		ReasonCode:      diagnosis.ReasonOK,
		LatencyMs:       max(e.now().Sub(start).Milliseconds(), 0),
	}); err != nil {
		return SignedOutboundResponse{}, err
	}

	outHeaders := maps.Clone(req.Headers)
	if outHeaders == nil {
		outHeaders = make(map[string]string)
	}
	outHeaders[profile.WireRules.Headers.Timestamp] = ts
	outHeaders[profile.WireRules.Headers.ServicePartnerID] = ver.OutboundPartnerID
	outHeaders[profile.WireRules.Headers.Signature] = sigB64
	if strings.TrimSpace(req.AccessToken) != "" {
		tok := strings.TrimSpace(req.AccessToken)
		if !strings.HasPrefix(strings.ToLower(tok), "bearer ") {
			tok = "Bearer " + tok
		}
		outHeaders[cmp.Or(profile.WireRules.Headers.Authorization.Header, "Authorization")] = tok
	}

	reqID := "req-" + uuid.NewV7().String()
	if e.hook != nil {
		e.hook.RecordRuntime(ctx, RuntimeCallContext{
			TenantID:    apiKey.TenantID,
			AppKeyID:    apiKey.ID,
			KeyPrefix:   apiKey.KeyPrefix,
			Environment: apiKey.Environment,
			Connection:  conn.Alias,
			Direction:   store.DirectionOutbound,
			Operation:   "OUTBOUND_SIGN_SERVICE",
			CallerIP:    CallerIPFromContext(ctx),
		}, reqID, true)
	}

	return SignedOutboundResponse{
		URL:         outboundBaseURL(conn, ver, apiKey.Environment) + targetPath,
		Headers:     outHeaders,
		Algorithm:   leg.Algorithm,
		Environment: apiKey.Environment,
		KeyVersion:  keyVersion,
		RequestID:   reqID,
	}, nil
}

// VerifyInboundRequest carries an incoming Bank request (Leg 3 B2B Token or Leg 4 Callback) for signature verification.
type VerifyInboundRequest struct {
	Connection string            `json:"connection"`
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body,omitempty"`
}

// VerifyInboundResponse reports verification validity, matched key version (including 24h grace keys), and reason code.
type VerifyInboundResponse struct {
	Valid             bool   `json:"valid"`
	ReasonCode        string `json:"reasonCode"`
	DiagnosisHint     string `json:"diagnosisHint,omitempty"`
	Leg               string `json:"leg,omitempty"`
	Algorithm         string `json:"algorithm,omitempty"`
	Environment       string `json:"environment"`
	MatchedKeyVersion int    `json:"matchedKeyVersion,omitzero"`
	RequestID         string `json:"requestId"`
}

// VerifyInbound authenticates incoming Bank requests on Leg 3 (B2B RSA) and Leg 4 (Callback HMAC) with 24h grace support.
//
// Purpose: Implements `POST /v1/verify/inbound`, anti-replay timestamp validation, and 0-secret mismatch diagnosis.
// Inputs: ctx (request context), rawAPIKey (Bearer `snap_test_...` or `snap_live_...`), req (VerifyInboundRequest).
// Outputs: VerifyInboundResponse (`valid: true/false` with `reasonCode`), or auth/scope error.
func (e *Engine) VerifyInbound(ctx context.Context, rawAPIKey string, req VerifyInboundRequest) (VerifyInboundResponse, error) {
	start := e.now()
	ctx, apiKey, conn, profile, err := e.authorizeAndResolve(ctx, rawAPIKey, req.Connection, store.DirectionInbound, func(preset.PresetLegs) string { return "INBOUND_VERIFY" })
	if err != nil {
		return VerifyInboundResponse{}, err
	}

	// Expire any elapsed VERIFY_ONLY versions (throttled to at most once per distinct engine clock second).
	e.accel.maybeExpireVerifyOnlyKeys(ctx, start)
	versions, err := e.accel.liveVersions(ctx, conn.CredentialID, apiKey.Environment, start)
	if err != nil {
		return VerifyInboundResponse{}, err
	}
	if len(versions) == 0 {
		return VerifyInboundResponse{}, fmt.Errorf("%w: credential %q has no %s configuration", ErrKeyNotActive, conn.CredentialName, apiKey.Environment)
	}

	method := cmp.Or(strings.ToUpper(strings.TrimSpace(req.Method)), "POST")
	rawPath := strings.TrimSpace(req.Path)
	reqID := "req-" + uuid.NewV7().String()

	legName, leg, allowedUnion := matchInboundLeg(method, rawPath, profile.Legs)
	if leg == nil {
		diag := diagnosis.DiagnosePathMismatch(method, rawPath, allowedUnion)
		_ = e.recordInboundAudit(ctx, apiKey, conn.Alias, "INBOUND_VERIFY", method, rawPath, 0, diag, start)
		return VerifyInboundResponse{
			Valid:         false,
			ReasonCode:    diag.Code,
			DiagnosisHint: diag.Hint,
			Environment:   apiKey.Environment,
			RequestID:     reqID,
		}, nil
	}

	action := "INBOUND_VERIFY_CALLBACK"
	if legName == preset.LegInboundB2BToken {
		action = "INBOUND_VERIFY_B2B"
	}

	tsHeader := lookupHeader(req.Headers, profile.WireRules.Headers.Timestamp)
	maxSkew := time.Duration(conn.AntiReplayWindowSec) * time.Second
	if _, tsErr := canonical.ParseAndValidateTimestamp(tsHeader, start, maxSkew); tsErr != nil {
		diag := diagnosis.FromValidationError(tsErr, maxSkew)
		_ = e.recordInboundAudit(ctx, apiKey, conn.Alias, action, method, rawPath, 0, diag, start)
		return VerifyInboundResponse{
			Valid:         false,
			ReasonCode:    diag.Code,
			DiagnosisHint: diag.Hint,
			Leg:           legName,
			Algorithm:     leg.Algorithm,
			Environment:   apiKey.Environment,
			RequestID:     reqID,
		}, nil
	}

	sigHeader := lookupHeader(req.Headers, profile.WireRules.Headers.Signature)
	if strings.TrimSpace(sigHeader) == "" {
		diag := diagnosis.Result{
			Code: diagnosis.ReasonMissingRequiredField,
			Hint: fmt.Sprintf("Header signature %q tidak ditemukan pada request masuk.", profile.WireRules.Headers.Signature),
		}
		_ = e.recordInboundAudit(ctx, apiKey, conn.Alias, action, method, rawPath, 0, diag, start)
		return VerifyInboundResponse{
			Valid:         false,
			ReasonCode:    diag.Code,
			DiagnosisHint: diag.Hint,
			Leg:           legName,
			Algorithm:     leg.Algorithm,
			Environment:   apiKey.Environment,
			RequestID:     reqID,
		}, nil
	}

	// Every live version is a candidate, whether or not X-CLIENT-KEY changed between them. On Leg 3 the
	// header only narrows the candidates to the versions that issued that client key.
	clientKey := lookupHeader(req.Headers, profile.WireRules.Headers.B2BClientKey)
	candidates := versions
	if legName == preset.LegInboundB2BToken {
		candidates = slices.DeleteFunc(slices.Clone(versions), func(v store.CredentialVersionRecord) bool {
			return v.InboundClientKey != "" && v.InboundClientKey != clientKey
		})
		if len(candidates) == 0 {
			diag := diagnosis.Result{
				Code: diagnosis.ReasonMissingRequiredField,
				Hint: fmt.Sprintf("Header %s tidak sesuai dengan Inbound Client Key yang terdaftar pada environment %s.", profile.WireRules.Headers.B2BClientKey, apiKey.Environment),
			}
			_ = e.recordInboundAudit(ctx, apiKey, conn.Alias, action, method, rawPath, 0, diag, start)
			return VerifyInboundResponse{
				Valid:         false,
				ReasonCode:    diag.Code,
				DiagnosisHint: diag.Hint,
				Leg:           legName,
				Algorithm:     leg.Algorithm,
				Environment:   apiKey.Environment,
				RequestID:     reqID,
			}, nil
		}
	}

	keyRole := store.KeyRoleInboundCallbackHMAC
	if leg.Algorithm == preset.AlgorithmRSASHA256PKCS1V15 {
		keyRole = store.KeyRoleInboundBankRSAPub
	}
	candidates = slices.DeleteFunc(candidates, func(v store.CredentialVersionRecord) bool {
		_, ok := v.Key(keyRole)
		return !ok
	})
	if len(candidates) == 0 {
		return VerifyInboundResponse{}, fmt.Errorf("%w: no active inbound %s credential configured", ErrKeyNotActive, keyRole)
	}

	authHeaderName := cmp.Or(profile.WireRules.Headers.Authorization.Header, "Authorization")
	in := canonical.Input{
		Method:      method,
		RelativeURL: rawPath,
		AccessToken: lookupHeader(req.Headers, authHeaderName),
		ClientKey:   cmp.Or(clientKey, candidates[0].InboundClientKey),
		Timestamp:   tsHeader,
		Body:        []byte(req.Body),
		Headers:     req.Headers,
	}

	spec := profile.CanonicalSpecForLeg(leg)
	if _, _, err := canonical.BuildStringToSign(spec, in); err != nil {
		diag := diagnosis.FromValidationError(err, maxSkew)
		_ = e.recordInboundAudit(ctx, apiKey, conn.Alias, action, method, rawPath, 0, diag, start)
		return VerifyInboundResponse{
			Valid:         false,
			ReasonCode:    diag.Code,
			DiagnosisHint: diag.Hint,
			Leg:           legName,
			Algorithm:     leg.Algorithm,
			Environment:   apiKey.Environment,
			RequestID:     reqID,
		}, nil
	}

	scope := verifyScope{tenantID: conn.TenantID, credential: conn.CredentialName, environment: apiKey.Environment, algorithm: leg.Algorithm, role: keyRole}
	matchedVer, malformedSig, err := e.verifyAgainstVersions(ctx, scope, candidates, clientKey, spec, in, sigHeader)
	if err != nil {
		return VerifyInboundResponse{}, err
	}
	if malformedSig {
		diag := diagnosis.Result{
			Code: diagnosis.ReasonMalformedSignature,
			Hint: "Nilai X-SIGNATURE bukan format Base64 yang valid.",
		}
		_ = e.recordInboundAudit(ctx, apiKey, conn.Alias, action, method, rawPath, 0, diag, start)
		return VerifyInboundResponse{
			Valid:         false,
			ReasonCode:    diag.Code,
			DiagnosisHint: diag.Hint,
			Leg:           legName,
			Algorithm:     leg.Algorithm,
			Environment:   apiKey.Environment,
			RequestID:     reqID,
		}, nil
	}

	if matchedVer > 0 {
		okDiag := diagnosis.Result{Code: diagnosis.ReasonOK}
		if err := e.recordInboundAudit(ctx, apiKey, conn.Alias, action, method, rawPath, matchedVer, okDiag, start); err != nil {
			return VerifyInboundResponse{}, err
		}
		if e.hook != nil {
			e.hook.RecordRuntime(ctx, RuntimeCallContext{
				TenantID:    apiKey.TenantID,
				AppKeyID:    apiKey.ID,
				KeyPrefix:   apiKey.KeyPrefix,
				Environment: apiKey.Environment,
				Connection:  conn.Alias,
				Direction:   store.DirectionInbound,
				Operation:   action,
				CallerIP:    CallerIPFromContext(ctx),
			}, reqID, true)
		}
		return VerifyInboundResponse{
			Valid:             true,
			ReasonCode:        diagnosis.ReasonOK,
			Leg:               legName,
			Algorithm:         leg.Algorithm,
			Environment:       apiKey.Environment,
			MatchedKeyVersion: matchedVer,
			RequestID:         reqID,
		}, nil
	}

	// Counterfactual diagnosis probe (zero secrets logged!).
	diag := diagnosis.DiagnoseSignatureMismatch(rawPath, spec.Body.Mode, func(altPath, altBodyMode string) bool {
		altSpec := spec
		altSpec.Body.Mode = altBodyMode
		altIn := in
		altIn.RelativeURL = altPath
		ver, _, verifyErr := e.verifyAgainstVersions(ctx, scope, candidates, clientKey, altSpec, altIn, sigHeader)
		return verifyErr == nil && ver > 0
	})

	_ = e.recordInboundAudit(ctx, apiKey, conn.Alias, action, method, rawPath, 0, diag, start)
	if e.hook != nil {
		e.hook.RecordRuntime(ctx, RuntimeCallContext{
			TenantID:    apiKey.TenantID,
			AppKeyID:    apiKey.ID,
			KeyPrefix:   apiKey.KeyPrefix,
			Environment: apiKey.Environment,
			Connection:  conn.Alias,
			Direction:   store.DirectionInbound,
			Operation:   action,
			CallerIP:    CallerIPFromContext(ctx),
		}, reqID, false)
	}
	return VerifyInboundResponse{
		Valid:         false,
		ReasonCode:    diag.Code,
		DiagnosisHint: diag.Hint,
		Leg:           legName,
		Algorithm:     leg.Algorithm,
		Environment:   apiKey.Environment,
		RequestID:     reqID,
	}, nil
}

// authorizeAndResolve validates the Bearer `SNAP_API_KEY`, checks scope/status gates, binds tenant context, and loads the connection snapshot.
//
// Purpose: Centralizes fail-closed authentication, tenant/environment isolation (`snap_test_` vs `snap_live_`), optional host RuntimeHook checks, and pause checks.
// Inputs: ctx (request context), rawAPIKey (Bearer token), connectionAlias, direction ("OUTBOUND"|"INBOUND"), operation selector for the pinned preset.
// Outputs: (tenantCtx, AppAPIKeyRecord, ConnectionRecord, parsed BankPreset, error).
func (e *Engine) authorizeAndResolve(
	ctx context.Context,
	rawAPIKey, connectionAlias, direction string, operation func(preset.PresetLegs) string,
) (context.Context, store.AppAPIKeyRecord, store.ConnectionRecord, preset.BankPreset, error) {
	trimmedKey := strings.TrimSpace(rawAPIKey)
	if stripped, ok := strings.CutPrefix(trimmedKey, "Bearer "); ok {
		trimmedKey = strings.TrimSpace(stripped)
	}
	if !strings.HasPrefix(trimmedKey, "snap_test_") && !strings.HasPrefix(trimmedKey, "snap_live_") {
		return ctx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, ErrUnauthenticated
	}

	sum := sha256.Sum256([]byte(trimmedKey))
	hashHex := hex.EncodeToString(sum[:])
	apiKey, err := e.accel.getAppAPIKeyByHash(ctx, hashHex)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ctx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, ErrUnauthenticated
		}
		return ctx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, err
	}
	if apiKey.Status != store.StatusActive {
		return ctx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, ErrUnauthenticated
	}

	tenantCtx := store.WithTenant(ctx, apiKey.TenantID)

	// Enforce prefix-to-environment lock invariant.
	if (strings.HasPrefix(trimmedKey, "snap_test_") && apiKey.Environment != store.EnvSandbox) ||
		(strings.HasPrefix(trimmedKey, "snap_live_") && apiKey.Environment != store.EnvProduction) {
		return tenantCtx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, ErrScopeDenied
	}

	alias := strings.ToLower(strings.TrimSpace(connectionAlias))
	if len(apiKey.AllowedConnections) > 0 && !slices.Contains(apiKey.AllowedConnections, alias) {
		return tenantCtx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, ErrScopeDenied
	}
	if len(apiKey.AllowedDirections) > 0 && !slices.Contains(apiKey.AllowedDirections, direction) {
		return tenantCtx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, ErrScopeDenied
	}

	conn, err := e.accel.getConnectionByAlias(tenantCtx, alias)
	// Resolve the leg from the pinned snapshot, but let host policy reject
	// the caller before exposing any lookup errors or loading credentials.
	var profile preset.BankPreset
	var presetErr error
	if err == nil {
		profile, presetErr = e.accel.parseOrCachedPreset(conn.ProfileHashSHA256, conn.ProfileYAMLSnapshot)
	}
	if e.hook != nil {
		if hookErr := e.hook.AuthorizeRuntime(tenantCtx, RuntimeCallContext{
			TenantID:    apiKey.TenantID,
			AppKeyID:    apiKey.ID,
			KeyPrefix:   apiKey.KeyPrefix,
			Environment: apiKey.Environment,
			Connection:  alias,
			Direction:   direction,
			Operation:   operation(profile.Legs),
			CallerIP:    CallerIPFromContext(ctx),
		}); hookErr != nil {
			return tenantCtx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, hookErr
		}
	}

	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return tenantCtx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, ErrNotAvailable
		}
		return tenantCtx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, err
	}
	if conn.Status != store.StatusActive {
		return tenantCtx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, fmt.Errorf("%w: connection %q is paused", ErrKeyNotActive, conn.Alias)
	}
	if (apiKey.Environment == store.EnvSandbox && conn.SandboxStatus != store.StatusActive) ||
		(apiKey.Environment == store.EnvProduction && conn.ProdStatus != store.StatusActive) {
		return tenantCtx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, fmt.Errorf("%w: environment %s is not active on %q", ErrKeyNotActive, apiKey.Environment, conn.Alias)
	}

	if presetErr != nil {
		return tenantCtx, store.AppAPIKeyRecord{}, store.ConnectionRecord{}, preset.BankPreset{}, presetErr
	}

	e.accel.maybeTouchAppAPIKey(tenantCtx, apiKey.ID, e.now())
	return tenantCtx, apiKey, conn, profile, nil
}

// recordInboundAudit writes a secret-free (`0 SECRET LOGGED`) inbound verification audit record to PostgreSQL.
//
// Purpose: Centralizes redacted audit logging for all inbound verification outcomes and diagnosis hints.
// Inputs: ctx, apiKey, alias, action, method, rawPath, keyVersion, diag (diagnosis.Result), start.
// Outputs: nil on durable write, or database error.
func (e *Engine) recordInboundAudit(
	ctx context.Context,
	apiKey store.AppAPIKeyRecord,
	alias, action, method, rawPath string,
	keyVersion int,
	diag diagnosis.Result,
	start time.Time,
) error {
	res := "VALID"
	if diag.Code != diagnosis.ReasonOK {
		res = "INVALID"
	}
	return e.accel.commitAuditEvent(ctx, store.AuditEventRecord{
		OccurredAt:      e.now(),
		AppAPIKeyID:     new(apiKey.ID),
		Actor:           "appkey:" + apiKey.Name,
		Action:          action,
		ConnectionAlias: alias,
		Environment:     apiKey.Environment,
		Direction:       store.DirectionInbound,
		MethodPath:      method + " " + stripQuery(rawPath),
		KeyVersion:      keyVersion,
		Result:          res,
		ReasonCode:      diag.Code,
		DiagnosisHint:   diag.Hint,
		LatencyMs:       max(e.now().Sub(start).Milliseconds(), 0),
	})
}

// matchInboundLeg selects InboundB2BToken or InboundCallback by exact method and path (without query) matching.
//
// Purpose: Routes incoming Bank requests automatically between Leg 3 (B2B RSA) and Leg 4 (Callback HMAC/RSA).
// Inputs: method (HTTP method), rawPath (relative URL), legs (preset.PresetLegs).
// Outputs: (legName string, matched *preset.LegSpec, allAllowedRoutes []string).
func matchInboundLeg(method, rawPath string, legs preset.PresetLegs) (string, *preset.LegSpec, []string) {
	var union []string
	if legs.InboundB2BToken != nil {
		union = append(union, legs.InboundB2BToken.Paths...)
		if matchesAllowedRoute(method, rawPath, legs.InboundB2BToken.Paths) {
			return preset.LegInboundB2BToken, legs.InboundB2BToken, union
		}
	}
	if legs.InboundCallback != nil {
		union = append(union, legs.InboundCallback.Paths...)
		if matchesAllowedRoute(method, rawPath, legs.InboundCallback.Paths) {
			return preset.LegInboundCallback, legs.InboundCallback, union
		}
	}
	return "", nil, union
}

// matchesAllowedRoute checks whether method and rawPath's path component match an allowlisted "METHOD /path" entry.
//
// Purpose: Enforces exact trailing-slash and method matching against preset leg route allowlists.
// Inputs: method (uppercase HTTP method), rawPath (relative path + optional '?query'), allowed ([]string).
// Outputs: true if matched verbatim, false otherwise.
func matchesAllowedRoute(method, rawPath string, allowed []string) bool {
	pathOnly := stripQuery(rawPath)
	for _, entry := range allowed {
		allowMethod, allowPath, ok := strings.Cut(strings.TrimSpace(entry), " ")
		if ok && strings.EqualFold(allowMethod, method) && pathOnly == allowPath {
			return true
		}
	}
	return false
}

// stripQuery returns only the path portion of rawURL before '?' so query parameters are never logged in audit_events.
//
// Purpose: Guarantees sensitive query parameters cannot leak into `method_path` audit columns (`0 SECRET LOGGED`).
// Inputs: rawURL (relative URL string).
// Outputs: Path component string without query parameters.
func stripQuery(rawURL string) string {
	pathOnly, _, _ := strings.Cut(rawURL, "?")
	return pathOnly
}

// lookupHeader retrieves a header value from headers ignoring ASCII letter case.
//
// Purpose: Normalizes HTTP header map lookups regardless of proxy/framework header casing.
// Inputs: headers (map[string]string), target (header name).
// Outputs: Trimmed header value string, or "" if absent.
func lookupHeader(headers map[string]string, target string) string {
	for k, v := range headers {
		if strings.EqualFold(k, target) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// formatWIBTimestamp formats t in Bank Indonesia SNAP standard Asia/Jakarta (`+07:00`) ISO-8601 format.
//
// Purpose: Generates compliant default `X-TIMESTAMP` headers (`YYYY-MM-DDTHH:MM:SS+07:00`) when omitted by caller.
// Inputs: t (time.Time).
// Outputs: Formatted ISO-8601 timestamp string in UTC+07:00.
func formatWIBTimestamp(t time.Time) string {
	wib := time.FixedZone("WIB", 7*3600)
	return t.In(wib).Format("2006-01-02T15:04:05-07:00")
}
