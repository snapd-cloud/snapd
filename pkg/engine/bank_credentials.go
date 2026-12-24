package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/snapd-cloud/snapd/pkg/canonical"
	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
	"github.com/snapd-cloud/snapd/pkg/diagnosis"
	"github.com/snapd-cloud/snapd/pkg/preset"
	"github.com/snapd-cloud/snapd/pkg/provider"
	"github.com/snapd-cloud/snapd/pkg/store"
)

// Rotation components name what a credential version changed. Key components reuse the store.KeyRole* names.
const (
	ComponentOutboundBaseURL   = "outbound_base_url"
	ComponentOutboundClientKey = "outbound_client_key"
	ComponentOutboundPartnerID = "outbound_partner_id"
	ComponentPartnerCode       = "partner_code"
	ComponentInboundClientKey  = "inbound_client_key"
	ComponentInboundPartnerID  = "inbound_partner_id"
)

// Grace policy sources reported with an effective grace window.
const (
	GraceSourceCredential = "credential"
	GraceSourceDefault    = "default"
)

// defaultGraceHours applies when the embedding host configures no GraceDefault.
const defaultGraceHours = 24

// maxUsageWindow bounds the audit window scanned by CredentialUsage.
const maxUsageWindow = store.MaxGraceHours * time.Hour

// CreateBankCredentialRequest registers one bank's shared 4-leg credential.
type CreateBankCredentialRequest struct {
	Name                 string `json:"name"`
	BankSlug             string `json:"bankSlug"`
	Description          string `json:"description,omitempty"`
	SandboxGraceHours    *int   `json:"sandboxGraceHours,omitzero"`
	ProductionGraceHours *int   `json:"productionGraceHours,omitzero"`
}

// CredentialEnvironmentView is the non-secret state of one credential environment.
type CredentialEnvironmentView struct {
	Environment string                          `json:"environment"`
	Configured  bool                            `json:"configured"`
	GraceHours  int                             `json:"graceHours"`
	GraceSource string                          `json:"graceSource"`
	Active      *store.CredentialVersionRecord  `json:"active,omitzero"`
	Transitions []store.CredentialVersionRecord `json:"transitions"`
	// PreparedRSA is our next outbound RSA key: the bank can install its public key while the current one keeps signing.
	PreparedRSA *store.KeyVersionRecord `json:"preparedRsa,omitzero"`
}

// BankCredentialDetail is a credential with the connections that share it and both environments.
type BankCredentialDetail struct {
	Credential   store.BankCredentialRecord           `json:"credential"`
	Connections  []store.ConnectionRecord             `json:"connections"`
	Environments map[string]CredentialEnvironmentView `json:"environments"`
}

// RotateBankCredentialRequest replaces any set of components of a credential environment in one new version.
// Empty strings and false flags leave a component unchanged.
type RotateBankCredentialRequest struct {
	OutboundClientKey             string `json:"outboundClientKey,omitempty"`
	OutboundPartnerID             string `json:"outboundPartnerId,omitempty"`
	PartnerCode                   string `json:"partnerCode,omitempty"`
	OutboundClientSecret          string `json:"outboundClientSecret,omitempty"`
	BankPublicKeyPEM              string `json:"bankPublicKeyPem,omitempty"`
	InboundClientKey              string `json:"inboundClientKey,omitempty"`
	GenerateInboundClientKey      bool   `json:"generateInboundClientKey,omitzero"`
	InboundPartnerID              string `json:"inboundPartnerId,omitempty"`
	InboundCallbackSecret         string `json:"inboundCallbackSecret,omitempty"`
	GenerateInboundCallbackSecret bool   `json:"generateInboundCallbackSecret,omitzero"`
	// RegenerateOutboundRSA signs with a new key at once: the bank rejects Leg 1 until it has installed the new public
	// key. Use PrepareOutboundRSA and ActivatePreparedRSA to rotate without that gap.
	RegenerateOutboundRSA bool `json:"regenerateOutboundRsa,omitzero"`
	// ActivatePreparedRSA is the fingerprint of the prepared key to sign with from now on.
	ActivatePreparedRSA string `json:"activatePreparedRsa,omitempty"`
	// EscrowOutboundRSA generates the RSA key in Escrow mode (sealed to the Recovery Key); fixed for the key's life.
	EscrowOutboundRSA bool `json:"escrowOutboundRsa,omitzero"`
	RSABits           int  `json:"rsaBits,omitzero"`
	// GraceHours overrides the credential's policy for this rotation only (0..720; 0 retires the old version now).
	GraceHours *int   `json:"graceHours,omitzero"`
	Actor      string `json:"actor,omitempty"`
	// ClientKeyGenerator lets an embedding service enforce its inbound X-CLIENT-KEY format.
	ClientKeyGenerator func() (string, error) `json:"-"`
}

// PrepareRSARequest configures an outbound RSA key that does not sign yet.
type PrepareRSARequest struct {
	RSABits int `json:"rsaBits,omitzero"`
	// EscrowOutboundRSA generates the key in Escrow mode (sealed to the Recovery Key); fixed for the key's life.
	EscrowOutboundRSA bool   `json:"escrowOutboundRsa,omitzero"`
	Actor             string `json:"actor,omitempty"`
}

// RotateBankCredentialResult reports the new version. Generated secrets appear here once and are never stored readable.
type RotateBankCredentialResult struct {
	Credential             string                         `json:"credential"`
	Environment            string                         `json:"environment"`
	Version                store.CredentialVersionRecord  `json:"version"`
	Previous               *store.CredentialVersionRecord `json:"previous,omitzero"`
	Changed                []string                       `json:"changed"`
	GraceHours             int                            `json:"graceHours"`
	ImpactedConnections    []string                       `json:"impactedConnections"`
	OutboundRSAPublicPEM   string                         `json:"outboundRsaPublicPem,omitempty"`
	OutboundRSAFingerprint string                         `json:"outboundRsaFingerprint,omitempty"`
	InboundClientKey       string                         `json:"inboundClientKey,omitempty"`
	InboundCallbackSecret  string                         `json:"inboundCallbackSecret,omitempty"`
	SecretShownOnce        bool                           `json:"secretShownOnce,omitzero"`
}

// RetireVersionRequest ends a grace window early.
type RetireVersionRequest struct {
	Reason string `json:"reason"`
	Actor  string `json:"actor,omitempty"`
}

// ExtendVersionRequest moves a grace window's end later.
type ExtendVersionRequest struct {
	Hours  int    `json:"hours"`
	Reason string `json:"reason,omitempty"`
	Actor  string `json:"actor,omitempty"`
}

// VersionUsage summarizes the successful runtime calls that matched one credential version.
type VersionUsage struct {
	Version      int              `json:"version"`
	State        string           `json:"state"`
	VerifyUntil  *time.Time       `json:"verifyUntil,omitzero"`
	Total        int64            `json:"total"`
	ByAction     map[string]int64 `json:"byAction"`
	LastSeen     *time.Time       `json:"lastSeen,omitzero"`
	SafeToRetire bool             `json:"safeToRetire"`
}

// CredentialUsageReport lists usage for every live version of a credential environment.
type CredentialUsageReport struct {
	Credential  string         `json:"credential"`
	Environment string         `json:"environment"`
	Since       time.Time      `json:"since"`
	Versions    []VersionUsage `json:"versions"`
}

// nonNil returns s, or an empty slice when s is nil, so JSON renders [] instead of null.
//
// Purpose: Stable array shapes in API responses.
// Inputs: s.
// Outputs: Non-nil slice.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// validEnvironment reports whether env names a SNAP environment slot.
//
// Purpose: Shares environment validation between credential and connection APIs.
// Inputs: env.
// Outputs: true for "sandbox" or "production".
func validEnvironment(env string) bool {
	return env == store.EnvSandbox || env == store.EnvProduction
}

// validCredentialName checks a credential name: 2-63 chars of a-z, 0-9 and '-', starting with a letter or digit.
//
// Purpose: Keeps names URL-safe; the name is also part of every envelope's AAD scope and never changes.
// Inputs: name.
// Outputs: true when valid.
func validCredentialName(name string) bool {
	if len(name) < 2 || len(name) > 63 || name[0] == '-' {
		return false
	}
	return strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
}

// validGraceHours reports whether hours fits the 0..store.MaxGraceHours range.
//
// Purpose: Enforces the 30-day maximum on every grace window.
// Inputs: hours.
// Outputs: true when valid.
func validGraceHours(hours int) bool {
	return hours >= 0 && hours <= store.MaxGraceHours
}

// credentialByName loads a credential and maps a miss to ErrNotAvailable.
//
// Purpose: Uniform lookup for every credential-scoped operation.
// Inputs: ctx (tenant context), name.
// Outputs: Credential, ErrNotAvailable, or storage error.
func (e *Engine) credentialByName(ctx context.Context, name string) (store.BankCredentialRecord, error) {
	cred, err := e.store.GetCredentialByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return store.BankCredentialRecord{}, fmt.Errorf("%w: credential %q", ErrNotAvailable, name)
	}
	return cred, err
}

// credentialEnv validates env and loads the credential.
//
// Purpose: Shared preamble of credential environment operations.
// Inputs: ctx, name, env.
// Outputs: Credential, or ErrInvalidRequest / ErrNotAvailable.
func (e *Engine) credentialEnv(ctx context.Context, name, env string) (store.BankCredentialRecord, error) {
	if !validEnvironment(env) {
		return store.BankCredentialRecord{}, fmt.Errorf("%w: environment must be sandbox or production", ErrInvalidRequest)
	}
	return e.credentialByName(ctx, name)
}

// activeVersion reads the ACTIVE version of a credential environment directly from storage.
//
// Purpose: Admin paths need fresh state rather than the runtime cache.
// Inputs: ctx, credentialID, env.
// Outputs: (version, true) when one exists, (zero, false) otherwise, or error.
func (e *Engine) activeVersion(ctx context.Context, credentialID, env string) (store.CredentialVersionRecord, bool, error) {
	list, err := e.store.ListCredentialVersions(ctx, credentialID, env, true, e.now())
	if err != nil {
		return store.CredentialVersionRecord{}, false, err
	}
	return firstActive(list)
}

// activeVersionCached reads the ACTIVE version through the runtime cache.
//
// Purpose: Hot-path lookup for outbound signing.
// Inputs: ctx, credentialID, env, refNow.
// Outputs: (version, true) when one exists, or error.
func (e *Engine) activeVersionCached(ctx context.Context, credentialID, env string, refNow time.Time) (store.CredentialVersionRecord, bool, error) {
	list, err := e.accel.liveVersions(ctx, credentialID, env, refNow)
	if err != nil {
		return store.CredentialVersionRecord{}, false, err
	}
	return firstActive(list)
}

// firstActive picks the ACTIVE version out of a live version list.
//
// Purpose: Shares the selection between cached and uncached reads.
// Inputs: list (live versions).
// Outputs: (version, true, nil) when found, otherwise (zero, false, nil).
func firstActive(list []store.CredentialVersionRecord) (store.CredentialVersionRecord, bool, error) {
	i := slices.IndexFunc(list, func(v store.CredentialVersionRecord) bool { return v.State == store.KeyStateActive })
	if i < 0 {
		return store.CredentialVersionRecord{}, false, nil
	}
	return list[i], true, nil
}

// outboundBaseURL returns the partner base URL a connection calls in env.
//
// Purpose: Applies the connection's own override before the credential's default.
// Inputs: conn, ver (ACTIVE version), env.
// Outputs: Base URL without trailing slash, or "" when neither is set.
func outboundBaseURL(conn store.ConnectionRecord, ver store.CredentialVersionRecord, env string) string {
	return cmp.Or(conn.BaseURLOverride(env), ver.OutboundBaseURL)
}

// EffectiveGraceHours resolves the grace window a rotation of cred in env would use.
//
// Purpose: Applies the per-integration override, then the host default, then 24 hours.
// Inputs: ctx, cred, env.
// Outputs: (hours clamped to 0..720, source "credential" or "default").
func (e *Engine) EffectiveGraceHours(ctx context.Context, cred store.BankCredentialRecord, env string) (int, string) {
	if o := cred.GraceOverride(env); o != nil {
		return min(max(*o, 0), store.MaxGraceHours), GraceSourceCredential
	}
	if e.graceDefault != nil {
		return min(max(e.graceDefault(ctx, env), 0), store.MaxGraceHours), GraceSourceDefault
	}
	return defaultGraceHours, GraceSourceDefault
}

// CreateBankCredential registers a new shared bank credential with no material yet.
//
// Purpose: First step of the shared-credential flow; connections of the same bank then point at it.
// Inputs: ctx (tenant context), req (name, bank slug, optional grace overrides).
// Outputs: Stored credential, or ErrInvalidRequest / ErrNotAvailable (unknown bank) / ErrConflict (name taken).
func (e *Engine) CreateBankCredential(ctx context.Context, req CreateBankCredentialRequest) (store.BankCredentialRecord, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if !validCredentialName(name) {
		return store.BankCredentialRecord{}, fmt.Errorf("%w: credential name must be 2-63 characters of a-z, 0-9 and '-'", ErrInvalidRequest)
	}
	for _, h := range []*int{req.SandboxGraceHours, req.ProductionGraceHours} {
		if h != nil && !validGraceHours(*h) {
			return store.BankCredentialRecord{}, fmt.Errorf("%w: grace hours must be between 0 and %d", ErrInvalidRequest, store.MaxGraceHours)
		}
	}
	presets, err := e.store.ListPresets(ctx, preset.ListFilter{Slug: strings.TrimSpace(req.BankSlug)})
	if err != nil {
		return store.BankCredentialRecord{}, err
	}
	if len(presets) == 0 {
		return store.BankCredentialRecord{}, fmt.Errorf("%w: no preset for bank %q", ErrNotAvailable, req.BankSlug)
	}
	cred, err := e.store.CreateCredential(ctx, store.BankCredentialRecord{
		Name:                 name,
		BankSlug:             presets[0].Slug,
		BankName:             presets[0].BankName,
		Description:          strings.TrimSpace(req.Description),
		SandboxGraceHours:    req.SandboxGraceHours,
		ProductionGraceHours: req.ProductionGraceHours,
	})
	if errors.Is(err, store.ErrConflict) {
		return store.BankCredentialRecord{}, fmt.Errorf("%w: credential %q already exists", ErrConflict, name)
	}
	return cred, err
}

// ListBankCredentials returns every credential of the tenant with its connections and environment state.
//
// Purpose: Powers the bank credential inventory (dashboard Screen 19, `GET /v1/credentials`).
// Inputs: ctx (tenant context).
// Outputs: Details ordered by name, or error.
func (e *Engine) ListBankCredentials(ctx context.Context) ([]BankCredentialDetail, error) {
	creds, err := e.store.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]BankCredentialDetail, 0, len(creds))
	for _, cred := range creds {
		d, err := e.credentialDetail(ctx, cred)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// GetBankCredential returns one credential with its connections and environment state.
//
// Purpose: Powers the credential detail view (dashboard Screens 20 and 25).
// Inputs: ctx (tenant context), name.
// Outputs: Detail, or ErrNotAvailable.
func (e *Engine) GetBankCredential(ctx context.Context, name string) (BankCredentialDetail, error) {
	cred, err := e.credentialByName(ctx, name)
	if err != nil {
		return BankCredentialDetail{}, err
	}
	return e.credentialDetail(ctx, cred)
}

// credentialDetail assembles the non-secret view of a credential.
//
// Purpose: Shared by list and get.
// Inputs: ctx, cred.
// Outputs: Detail with connections, ACTIVE version, open transitions and effective grace per environment.
func (e *Engine) credentialDetail(ctx context.Context, cred store.BankCredentialRecord) (BankCredentialDetail, error) {
	conns, err := e.store.ListConnectionsByCredential(ctx, cred.ID)
	if err != nil {
		return BankCredentialDetail{}, err
	}
	d := BankCredentialDetail{Credential: cred, Connections: nonNil(conns), Environments: map[string]CredentialEnvironmentView{}}
	for _, env := range []string{store.EnvSandbox, store.EnvProduction} {
		live, err := e.store.ListCredentialVersions(ctx, cred.ID, env, true, e.now())
		if err != nil {
			return BankCredentialDetail{}, err
		}
		hours, source := e.EffectiveGraceHours(ctx, cred, env)
		view := CredentialEnvironmentView{Environment: env, GraceHours: hours, GraceSource: source, Transitions: []store.CredentialVersionRecord{}}
		for _, v := range live {
			if v.State == store.KeyStateActive {
				view.Active, view.Configured = new(v), true
			} else {
				view.Transitions = append(view.Transitions, v)
			}
		}
		prepared, err := e.store.PreparedRSAKey(ctx, cred.ID, env)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return BankCredentialDetail{}, err
		}
		if err == nil {
			view.PreparedRSA = &prepared
		}
		d.Environments[env] = view
	}
	return d, nil
}

// SetCredentialGracePolicy sets or clears one environment's grace override on a credential.
//
// Purpose: Per-integration override of the workspace default grace window (nil follows the default).
// Inputs: ctx, name, env, hours (nil or 0..720), actor.
// Outputs: Updated credential, or ErrInvalidRequest / ErrNotAvailable.
func (e *Engine) SetCredentialGracePolicy(ctx context.Context, name, env string, hours *int, actor string) (store.BankCredentialRecord, error) {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return store.BankCredentialRecord{}, err
	}
	if hours != nil && !validGraceHours(*hours) {
		return store.BankCredentialRecord{}, fmt.Errorf("%w: grace hours must be between 0 and %d", ErrInvalidRequest, store.MaxGraceHours)
	}
	updated, err := e.store.SetCredentialGraceOverride(ctx, cred.ID, env, hours)
	if err != nil {
		return store.BankCredentialRecord{}, err
	}
	policy := "default"
	if hours != nil {
		policy = fmt.Sprintf("%dh", *hours)
	}
	e.auditCredential(ctx, actor, "CREDENTIAL_GRACE_POLICY_UPDATED", cred.Name, env, 0, "grace="+policy)
	return updated, nil
}

// secretPolicy intersects the HMAC secret byte lengths allowed by every preset attached to the credential.
//
// Purpose: A shared secret must satisfy every connection's bank preset.
// Inputs: ctx, cred.
// Outputs: (allowed lengths, restricted) where restricted=false means any length is accepted, or error.
func (e *Engine) secretPolicy(ctx context.Context, cred store.BankCredentialRecord) ([]int, bool, error) {
	conns, err := e.store.ListConnectionsByCredential(ctx, cred.ID)
	if err != nil {
		return nil, false, err
	}
	var allowed []int
	restricted := false
	for _, conn := range conns {
		// Admin path: parse the stored snapshot itself rather than trusting a hash-keyed cache entry.
		profile, err := preset.ParseYAML([]byte(conn.ProfileYAMLSnapshot))
		if err != nil {
			return nil, false, err
		}
		lengths := profile.WireRules.SecretPolicy.AllowedByteLengths
		if len(lengths) == 0 {
			continue
		}
		if !restricted {
			allowed, restricted = slices.Clone(lengths), true
			continue
		}
		allowed = slices.DeleteFunc(allowed, func(n int) bool { return !slices.Contains(lengths, n) })
	}
	return allowed, restricted, nil
}

// prepareRSA generates a sealed RSA keypair scoped to the credential.
//
// Purpose: Builds our outbound signing key without committing it. In Escrow mode the private key is also sealed to
// the Recovery Key before the provider erases it; otherwise it stays non-exportable for its whole life.
// Inputs: ctx, cred, env, bits, escrowMode.
// Outputs: Sealed key record, or ErrInvalidRequest (vault failure, or Escrow mode without a Recovery Key).
func (e *Engine) prepareRSA(ctx context.Context, cred store.BankCredentialRecord, env string, bits int, escrowMode bool) (store.KeyVersionRecord, error) {
	req := provider.CreateRSARequest{
		KeyID:    fmt.Sprintf("%s-%s-rsa", cred.Name, env),
		Bits:     bits,
		ScopeAAD: provider.ScopeAADForTenant(cred.TenantID, cred.Name, env, store.DirectionOutbound, store.KeyRoleOutboundRSA),
	}
	id := uuid.NewV7().String()
	var seal *store.EscrowSeal
	if escrowMode {
		rcpt, err := e.recoveryRecipient(ctx)
		if err != nil {
			return store.KeyVersionRecord{}, err
		}
		if rcpt.IsZero() {
			return store.KeyVersionRecord{}, fmt.Errorf("%w: Escrow mode needs a Recovery Key; set one up first", ErrInvalidRequest)
		}
		req.Escrow = func(pem []byte) (err error) {
			seal, err = e.sealEscrow(ctx, rcpt, cred, env, store.KeyRoleOutboundRSA, id, pem)
			return err
		}
	}
	created, err := e.vault.CreateRSA(ctx, req)
	if err != nil {
		return store.KeyVersionRecord{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	return store.KeyVersionRecord{
		ID:                id,
		KeyRole:           store.KeyRoleOutboundRSA,
		Provider:          created.Ref.Provider,
		EncryptedEnvelope: created.EncryptedEnvelope,
		PublicPEM:         string(created.PublicKeyPEM),
		FingerprintSHA256: created.FingerprintSHA256,
		Escrow:            seal,
	}, nil
}

// prepareHMAC seals a raw HMAC secret scoped to the credential after checking the presets' byte-length policy.
//
// Purpose: Seals 36-byte UUID or 64-byte secrets exactly as given (never padded, hashed or decoded), and seals an
// escrow copy to the tenant's Recovery Key when one is configured (seal-on-write).
// Inputs: ctx, cred, env, direction, keyRole, secretBytes (raw UTF-8 bytes).
// Outputs: Sealed key record, or ErrInvalidRequest.
func (e *Engine) prepareHMAC(ctx context.Context, cred store.BankCredentialRecord, env, direction, keyRole string, secretBytes []byte) (store.KeyVersionRecord, error) {
	allowed, restricted, err := e.secretPolicy(ctx, cred)
	if err != nil {
		return store.KeyVersionRecord{}, err
	}
	if restricted && !slices.Contains(allowed, len(secretBytes)) {
		return store.KeyVersionRecord{}, fmt.Errorf("%w: secret length %d bytes not in preset allowedByteLengths %v", ErrInvalidRequest, len(secretBytes), allowed)
	}
	prov, err := e.vault.ProvisionHMAC(ctx, provider.ProvisionHMACRequest{
		KeyID:       fmt.Sprintf("%s-%s-%s", cred.Name, env, keyRole),
		SecretBytes: secretBytes,
		ScopeAAD:    provider.ScopeAADForTenant(cred.TenantID, cred.Name, env, direction, keyRole),
	})
	if err != nil {
		return store.KeyVersionRecord{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	rec := store.KeyVersionRecord{ID: uuid.NewV7().String(), KeyRole: keyRole, Provider: prov.Ref.Provider, EncryptedEnvelope: prov.EncryptedEnvelope}
	rcpt, err := e.recoveryRecipient(ctx)
	if err != nil {
		return store.KeyVersionRecord{}, err
	}
	if !rcpt.IsZero() {
		if rec.Escrow, err = e.sealEscrow(ctx, rcpt, cred, env, keyRole, rec.ID, secretBytes); err != nil {
			return store.KeyVersionRecord{}, err
		}
	}
	return rec, nil
}

// prepareBankKey parses, normalizes and fingerprints the bank's RSA public key.
//
// Purpose: Imports the .pem used to verify Leg 3 inbound B2B requests.
// Inputs: pemBytes.
// Outputs: Key record, or ErrInvalidRequest on weak or malformed PEM.
func prepareBankKey(pemBytes []byte) (store.KeyVersionRecord, error) {
	pub, err := snapcrypto.ParsePublicKeyPEM(pemBytes)
	if err != nil {
		return store.KeyVersionRecord{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	normPEM, pemErr := snapcrypto.EncodePublicKeyPEM(pub)
	fp, fpErr := snapcrypto.PublicKeyFingerprintSHA256(pub)
	if err := errors.Join(pemErr, fpErr); err != nil {
		return store.KeyVersionRecord{}, err
	}
	return store.KeyVersionRecord{KeyRole: store.KeyRoleInboundBankRSAPub, Provider: "x509-spki", PublicPEM: string(normPEM), FingerprintSHA256: fp}, nil
}

// componentSetter applies string component changes to a version and records what changed.
type componentSetter struct {
	changed []string
	rotate  bool
}

// set assigns val to field when it is non-empty and different, recording the component.
//
// Purpose: One rule for every identifier: empty keeps, equal keeps, otherwise replace. Replacing a non-empty
// identity component (client keys) means the bank must switch, so it requires a new version.
// Inputs: field (pointer into the next version), val, component name, identity (true for X-CLIENT-KEY values).
// Outputs: None; updates field, changed and rotate.
func (c *componentSetter) set(field *string, val, component string, identity bool) {
	val = strings.TrimSpace(val)
	if val == "" || val == *field {
		return
	}
	if *field != "" && identity {
		c.rotate = true
	}
	*field = val
	c.changed = append(c.changed, component)
}

// ConfigureCredentialEnvironment sets up or edits one environment of a bank credential.
//
// Purpose: First configuration writes version 1. Later calls fill empty slots and edit non-secret metadata in place;
// replacing a client key or key that is already set rotates it into a new version with the credential's grace window.
// Configuring Sandbox activates Sandbox on every connection of the credential; Production is activated per connection.
// Inputs: ctx, name, env, req (ConfigureEnvironmentRequest).
// Outputs: ConfigureEnvironmentResult with public fingerprints and versions, or error.
func (e *Engine) ConfigureCredentialEnvironment(ctx context.Context, name, env string, req ConfigureEnvironmentRequest) (ConfigureEnvironmentResult, error) {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return ConfigureEnvironmentResult{}, err
	}
	var keys []store.KeyVersionRecord
	if req.GenerateOutboundRSA {
		k, err := e.prepareRSA(ctx, cred, env, cmp.Or(req.RSABits, 2048), req.EscrowOutboundRSA)
		if err != nil {
			return ConfigureEnvironmentResult{}, err
		}
		keys = append(keys, k)
	}
	if req.OutboundClientSecret != "" {
		k, err := e.prepareHMAC(ctx, cred, env, store.DirectionOutbound, store.KeyRoleOutboundHMAC, []byte(req.OutboundClientSecret))
		if err != nil {
			return ConfigureEnvironmentResult{}, err
		}
		keys = append(keys, k)
	}
	if strings.TrimSpace(req.BankPublicKeyPEM) != "" {
		k, err := prepareBankKey([]byte(req.BankPublicKeyPEM))
		if err != nil {
			return ConfigureEnvironmentResult{}, err
		}
		keys = append(keys, k)
	}
	if req.InboundCallbackSecret != "" {
		k, err := e.prepareHMAC(ctx, cred, env, store.DirectionInbound, store.KeyRoleInboundCallbackHMAC, []byte(req.InboundCallbackSecret))
		if err != nil {
			return ConfigureEnvironmentResult{}, err
		}
		keys = append(keys, k)
	}

	grace, _ := e.EffectiveGraceHours(ctx, cred, env)
	ver, prev, err := e.store.ReviseCredential(ctx, store.CredentialRevision{
		CredentialID: cred.ID,
		Environment:  env,
		NewKeys:      keys,
		Grace:        time.Duration(grace) * time.Hour,
		Now:          e.now(),
		Actor:        cmp.Or(strings.TrimSpace(req.Actor), "admin"),
		Apply: func(cur store.CredentialVersionRecord, _ bool) (store.CredentialVersionRecord, bool, error) {
			next := cur
			c := componentSetter{}
			c.set(&next.OutboundBaseURL, strings.TrimRight(strings.TrimSpace(req.OutboundBaseURL), "/"), ComponentOutboundBaseURL, false)
			c.set(&next.OutboundClientKey, req.OutboundClientKey, ComponentOutboundClientKey, true)
			c.set(&next.OutboundPartnerID, req.OutboundPartnerID, ComponentOutboundPartnerID, false)
			c.set(&next.PartnerCode, req.PartnerCode, ComponentPartnerCode, false)
			c.set(&next.InboundClientKey, req.InboundClientKey, ComponentInboundClientKey, true)
			c.set(&next.InboundPartnerID, req.InboundPartnerID, ComponentInboundPartnerID, false)
			next.OutboundPartnerID = cmp.Or(next.OutboundPartnerID, next.OutboundClientKey)
			next.InboundClientKey = cmp.Or(next.InboundClientKey, next.OutboundClientKey)
			for _, k := range keys {
				if cur.KeyID(k.KeyRole) != "" {
					c.rotate = true
				}
				c.changed = append(c.changed, k.KeyRole)
			}
			if next.OutboundBaseURL == "" || next.OutboundClientKey == "" {
				return next, false, fmt.Errorf("%w: outboundBaseUrl and outboundClientKey are required", ErrInvalidRequest)
			}
			next.ChangedComponents = c.changed
			return next, !c.rotate, nil
		},
	})
	if err != nil {
		return ConfigureEnvironmentResult{}, err
	}
	if env == store.EnvSandbox {
		if err := e.store.SetCredentialConnectionsEnvStatus(ctx, cred.ID, env, store.StatusActive); err != nil {
			return ConfigureEnvironmentResult{}, err
		}
	}
	e.accel.invalidateAll()

	res := ConfigureEnvironmentResult{Credential: cred.Name, Environment: env, CredentialVersion: ver.Version, Rotated: prev != nil}
	action := "CREDENTIAL_CONFIGURED"
	if prev != nil {
		res.GraceHours, action = grace, "CREDENTIAL_ROTATED"
	}
	for _, k := range keys {
		kv := ver.Keys[k.KeyRole]
		switch k.KeyRole {
		case store.KeyRoleOutboundRSA:
			res.OutboundRSAVersion, res.OutboundRSAPublicPEM, res.OutboundRSAFingerprint = kv.Version, kv.PublicPEM, kv.FingerprintSHA256
		case store.KeyRoleOutboundHMAC:
			res.OutboundHMACVersion = kv.Version
		case store.KeyRoleInboundBankRSAPub:
			res.InboundBankRSAVersion, res.InboundBankFingerprint = kv.Version, kv.FingerprintSHA256
		case store.KeyRoleInboundCallbackHMAC:
			res.InboundCallbackVersion = kv.Version
		}
	}
	e.auditCredential(ctx, req.Actor, action, cred.Name, env, ver.Version, strings.Join(ver.ChangedComponents, ","))
	return res, nil
}

// RotateBankCredential replaces any combination of components (X-CLIENT-KEY, Client Secret, bank .pem, our RSA key,
// callback secret, partner IDs) in one new version.
//
// Purpose: Multi-component zero-downtime rotation. The previous version stays VERIFY_ONLY for the grace window, so
// inbound requests signed with either version verify, whether or not X-CLIENT-KEY changed.
// Inputs: ctx, name, env, req (RotateBankCredentialRequest).
// Outputs: RotateBankCredentialResult (generated secrets shown once), ErrKeyNotActive when the environment was never
// configured, or ErrInvalidRequest when nothing changes.
func (e *Engine) RotateBankCredential(ctx context.Context, name, env string, req RotateBankCredentialRequest) (RotateBankCredentialResult, error) {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return RotateBankCredentialResult{}, err
	}
	grace, _ := e.EffectiveGraceHours(ctx, cred, env)
	if req.GraceHours != nil {
		if !validGraceHours(*req.GraceHours) {
			return RotateBankCredentialResult{}, fmt.Errorf("%w: graceHours must be between 0 and %d", ErrInvalidRequest, store.MaxGraceHours)
		}
		grace = *req.GraceHours
	}
	if err := checkRSABits(req.RSABits); err != nil {
		return RotateBankCredentialResult{}, err
	}
	preparedRSA := strings.TrimSpace(req.ActivatePreparedRSA)
	if preparedRSA != "" && req.RegenerateOutboundRSA {
		return RotateBankCredentialResult{}, fmt.Errorf("%w: choose either activatePreparedRsa or regenerateOutboundRsa", ErrInvalidRequest)
	}

	res := RotateBankCredentialResult{Credential: cred.Name, Environment: env, GraceHours: grace}
	inboundClientKey := strings.TrimSpace(req.InboundClientKey)
	if req.GenerateInboundClientKey {
		if inboundClientKey, err = generateClientKey(req.ClientKeyGenerator); err != nil {
			return RotateBankCredentialResult{}, err
		}
		res.InboundClientKey = inboundClientKey
	}
	callbackSecretValue := req.InboundCallbackSecret
	if req.GenerateInboundCallbackSecret {
		allowed, restricted, err := e.secretPolicy(ctx, cred)
		if err != nil {
			return RotateBankCredentialResult{}, err
		}
		if restricted && len(allowed) == 0 {
			return RotateBankCredentialResult{}, fmt.Errorf("%w: connections of %q allow no common secret length", ErrInvalidRequest, cred.Name)
		}
		if callbackSecretValue, err = callbackSecret(allowed); err != nil {
			return RotateBankCredentialResult{}, err
		}
		res.InboundCallbackSecret, res.SecretShownOnce = callbackSecretValue, true
	}

	var keys []store.KeyVersionRecord
	if req.RegenerateOutboundRSA {
		k, err := e.prepareRSA(ctx, cred, env, cmp.Or(req.RSABits, 2048), req.EscrowOutboundRSA)
		if err != nil {
			return RotateBankCredentialResult{}, err
		}
		keys = append(keys, k)
		res.OutboundRSAPublicPEM, res.OutboundRSAFingerprint = k.PublicPEM, k.FingerprintSHA256
	}
	if req.OutboundClientSecret != "" {
		k, err := e.prepareHMAC(ctx, cred, env, store.DirectionOutbound, store.KeyRoleOutboundHMAC, []byte(req.OutboundClientSecret))
		if err != nil {
			return RotateBankCredentialResult{}, err
		}
		keys = append(keys, k)
	}
	if strings.TrimSpace(req.BankPublicKeyPEM) != "" {
		k, err := prepareBankKey([]byte(req.BankPublicKeyPEM))
		if err != nil {
			return RotateBankCredentialResult{}, err
		}
		keys = append(keys, k)
	}
	if callbackSecretValue != "" {
		k, err := e.prepareHMAC(ctx, cred, env, store.DirectionInbound, store.KeyRoleInboundCallbackHMAC, []byte(callbackSecretValue))
		if err != nil {
			return RotateBankCredentialResult{}, err
		}
		keys = append(keys, k)
	}

	ver, prev, err := e.store.ReviseCredential(ctx, store.CredentialRevision{
		CredentialID: cred.ID,
		Environment:  env,
		NewKeys:      keys,
		PreparedRSA:  preparedRSA,
		Grace:        time.Duration(grace) * time.Hour,
		Now:          e.now(),
		Actor:        cmp.Or(strings.TrimSpace(req.Actor), "admin"),
		Apply: func(cur store.CredentialVersionRecord, exists bool) (store.CredentialVersionRecord, bool, error) {
			if !exists {
				return cur, false, fmt.Errorf("%w: configure %s on %q before rotating it", ErrKeyNotActive, env, cred.Name)
			}
			next := cur
			c := componentSetter{}
			c.set(&next.OutboundClientKey, req.OutboundClientKey, ComponentOutboundClientKey, true)
			c.set(&next.OutboundPartnerID, req.OutboundPartnerID, ComponentOutboundPartnerID, false)
			c.set(&next.PartnerCode, req.PartnerCode, ComponentPartnerCode, false)
			c.set(&next.InboundClientKey, inboundClientKey, ComponentInboundClientKey, true)
			c.set(&next.InboundPartnerID, req.InboundPartnerID, ComponentInboundPartnerID, false)
			for _, k := range keys {
				c.changed = append(c.changed, k.KeyRole)
			}
			if preparedRSA != "" {
				c.changed = append(c.changed, store.KeyRoleOutboundRSA)
			}
			if len(c.changed) == 0 {
				return next, false, fmt.Errorf("%w: nothing to rotate, every component matches the active version", ErrInvalidRequest)
			}
			next.ChangedComponents = c.changed
			return next, false, nil
		},
	})
	if errors.Is(err, store.ErrNotFound) {
		// The credential itself was found above, so only the prepared key can be missing.
		return RotateBankCredentialResult{}, fmt.Errorf("%w: the prepared RSA key was replaced, discarded or already activated", ErrKeyNotActive)
	}
	if err != nil {
		return RotateBankCredentialResult{}, err
	}
	e.accel.invalidateAll()

	if preparedRSA != "" {
		k := ver.Keys[store.KeyRoleOutboundRSA]
		res.OutboundRSAPublicPEM, res.OutboundRSAFingerprint = k.PublicPEM, k.FingerprintSHA256
	}
	res.Version, res.Previous, res.Changed = ver, prev, ver.ChangedComponents
	conns, err := e.store.ListConnectionsByCredential(ctx, cred.ID)
	if err != nil {
		return RotateBankCredentialResult{}, err
	}
	res.ImpactedConnections = []string{}
	for _, c := range conns {
		res.ImpactedConnections = append(res.ImpactedConnections, c.Alias)
	}
	e.auditCredential(ctx, req.Actor, "CREDENTIAL_ROTATED", cred.Name, env, ver.Version,
		fmt.Sprintf("%s; grace=%dh", strings.Join(res.Changed, ","), grace))
	return res, nil
}

// checkRSABits accepts the RSA key sizes snapd generates; 0 means the default.
//
// Purpose: Shared by rotating and preparing a key.
// Inputs: bits.
// Outputs: nil, or ErrInvalidRequest.
func checkRSABits(bits int) error {
	switch bits {
	case 0, 2048, 3072, 4096:
		return nil
	}
	return fmt.Errorf("%w: rsaBits must be 2048, 3072 or 4096", ErrInvalidRequest)
}

// PrepareOutboundRSA generates our next outbound RSA key without using it.
//
// Purpose: A bank verifies Leg 1 with the public key it holds, so a new key may only sign once the bank has installed
// it. This key waits until RotateBankCredential activates it by fingerprint. Preparing again replaces the waiting key.
// Inputs: ctx, name, env, req (key size and Escrow mode).
// Outputs: The key's public part, ErrKeyNotActive when the environment was never configured, or ErrInvalidRequest.
func (e *Engine) PrepareOutboundRSA(ctx context.Context, name, env string, req PrepareRSARequest) (store.KeyVersionRecord, error) {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return store.KeyVersionRecord{}, err
	}
	if err := checkRSABits(req.RSABits); err != nil {
		return store.KeyVersionRecord{}, err
	}
	if _, ok, err := e.activeVersion(ctx, cred.ID, env); err != nil {
		return store.KeyVersionRecord{}, err
	} else if !ok {
		return store.KeyVersionRecord{}, fmt.Errorf("%w: configure %s on %q before preparing its next key", ErrKeyNotActive, env, cred.Name)
	}
	key, err := e.prepareRSA(ctx, cred, env, cmp.Or(req.RSABits, 2048), req.EscrowOutboundRSA)
	if err != nil {
		return store.KeyVersionRecord{}, err
	}
	key.CredentialID, key.Environment = cred.ID, env
	stored, err := e.store.PrepareRSAKey(ctx, key)
	if err != nil {
		return store.KeyVersionRecord{}, err
	}
	e.auditCredential(ctx, req.Actor, "CREDENTIAL_RSA_PREPARED", cred.Name, env, 0, "fingerprint="+stored.FingerprintSHA256)
	return stored, nil
}

// DiscardPreparedRSA deletes the outbound RSA key that waits to be activated.
//
// Purpose: Undo for PrepareOutboundRSA; the key that signs now is not affected.
// Inputs: ctx, name, env, actor.
// Outputs: nil, or ErrNotAvailable when no key waits.
func (e *Engine) DiscardPreparedRSA(ctx context.Context, name, env, actor string) error {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return err
	}
	if err := e.store.DiscardPreparedRSAKey(ctx, cred.ID, env); errors.Is(err, store.ErrNotFound) {
		return ErrNotAvailable
	} else if err != nil {
		return err
	}
	e.auditCredential(ctx, actor, "CREDENTIAL_RSA_DISCARDED", cred.Name, env, 0, "")
	return nil
}

// ListCredentialVersions returns the full version history of a credential environment, newest first.
//
// Purpose: Powers the version history card (Screen 25).
// Inputs: ctx, name, env.
// Outputs: Versions, or ErrInvalidRequest / ErrNotAvailable.
func (e *Engine) ListCredentialVersions(ctx context.Context, name, env string) ([]store.CredentialVersionRecord, error) {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return nil, err
	}
	list, err := e.store.ListCredentialVersions(ctx, cred.ID, env, false, e.now())
	return nonNil(list), err
}

// RetireCredentialVersion ends a version's VERIFY_ONLY grace window now.
//
// Purpose: Early end of a rotation transition once the bank uses the new version; old material is rejected at once.
// Inputs: ctx, name, env, version, req (reason required, actor).
// Outputs: Retired version, ErrInvalidRequest (no reason), ErrNotAvailable, or ErrConflict (ACTIVE or already retired).
func (e *Engine) RetireCredentialVersion(ctx context.Context, name, env string, version int, req RetireVersionRequest) (store.CredentialVersionRecord, error) {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return store.CredentialVersionRecord{}, err
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" || len(reason) > 500 {
		return store.CredentialVersionRecord{}, fmt.Errorf("%w: reason is required (max 500 characters)", ErrInvalidRequest)
	}
	actor := cmp.Or(strings.TrimSpace(req.Actor), "admin")
	v, err := e.store.RetireCredentialVersion(ctx, cred.ID, env, version, e.now(), actor, reason)
	if err != nil {
		return store.CredentialVersionRecord{}, mapVersionError(err, cred.Name, env, version)
	}
	e.accel.invalidateAll()
	e.auditCredential(ctx, actor, "CREDENTIAL_VERSION_RETIRED", cred.Name, env, version, reason)
	return v, nil
}

// ExtendCredentialVersion moves a VERIFY_ONLY version's grace deadline later, at most 30 days after its rotation.
//
// Purpose: Gives a bank that has not switched yet more time without rotating again.
// Inputs: ctx, name, env, version, req (hours 1..720, optional reason, actor).
// Outputs: Updated version, ErrInvalidRequest, ErrNotAvailable, or ErrConflict (closed window or cap reached).
func (e *Engine) ExtendCredentialVersion(ctx context.Context, name, env string, version int, req ExtendVersionRequest) (store.CredentialVersionRecord, error) {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return store.CredentialVersionRecord{}, err
	}
	if req.Hours < 1 || req.Hours > store.MaxGraceHours {
		return store.CredentialVersionRecord{}, fmt.Errorf("%w: hours must be between 1 and %d", ErrInvalidRequest, store.MaxGraceHours)
	}
	v, err := e.store.ExtendCredentialVersion(ctx, cred.ID, env, version, req.Hours, e.now())
	if err != nil {
		return store.CredentialVersionRecord{}, mapVersionError(err, cred.Name, env, version)
	}
	e.accel.invalidateAll()
	e.auditCredential(ctx, req.Actor, "CREDENTIAL_VERSION_EXTENDED", cred.Name, env, version,
		strings.TrimSpace(fmt.Sprintf("+%dh %s", req.Hours, strings.TrimSpace(req.Reason))))
	return v, nil
}

// mapVersionError converts store errors of a version update into engine errors.
//
// Purpose: Uniform 404 / 409 mapping for retire and extend.
// Inputs: err, name, env, version.
// Outputs: ErrNotAvailable, ErrConflict, or err unchanged.
func mapVersionError(err error, name, env string, version int) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("%w: version %d of %s/%s", ErrNotAvailable, version, name, env)
	case errors.Is(err, store.ErrConflict):
		return fmt.Errorf("%w: %w (only a VERIFY_ONLY version inside its grace window, below the 30-day cap, can change)", ErrConflict, err)
	}
	return err
}

// CredentialUsage counts successful runtime calls per live version over the last window.
//
// Purpose: Tells the operator whether the bank still uses an old version before ending its transition early.
// Inputs: ctx, name, env, window (0 means 6 hours; capped at 30 days).
// Outputs: Report with one entry per live version (zero counts included), or error.
func (e *Engine) CredentialUsage(ctx context.Context, name, env string, window time.Duration) (CredentialUsageReport, error) {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return CredentialUsageReport{}, err
	}
	if window <= 0 {
		window = 6 * time.Hour
	}
	now := e.now()
	since := now.Add(-min(window, maxUsageWindow))
	live, err := e.store.ListCredentialVersions(ctx, cred.ID, env, true, now)
	if err != nil {
		return CredentialUsageReport{}, err
	}
	rows, err := e.store.CredentialUsage(ctx, cred.ID, env, since)
	if err != nil {
		return CredentialUsageReport{}, err
	}
	report := CredentialUsageReport{Credential: cred.Name, Environment: env, Since: since, Versions: []VersionUsage{}}
	for _, v := range live {
		u := VersionUsage{Version: v.Version, State: v.State, VerifyUntil: v.VerifyUntil, ByAction: map[string]int64{}}
		for _, r := range rows {
			if r.Version != v.Version {
				continue
			}
			u.Total += r.Count
			u.ByAction[r.Action] = r.Count
			if u.LastSeen == nil || r.LastSeen.After(*u.LastSeen) {
				u.LastSeen = new(r.LastSeen)
			}
		}
		u.SafeToRetire = v.State == store.KeyStateVerifyOnly && u.Total == 0
		report.Versions = append(report.Versions, u)
	}
	return report, nil
}

// ExportCredentialPublicKey returns our active outbound RSA public key as PEM, fingerprint and `.zip` bundle.
//
// Purpose: Public key delivery to the bank (`FR-13`); every connection of the credential uses this key.
// Inputs: ctx, name, env.
// Outputs: (pem, fingerprint, zip bytes, error); ErrKeyNotActive when no RSA key is active.
func (e *Engine) ExportCredentialPublicKey(ctx context.Context, name, env string) (string, string, []byte, error) {
	cred, err := e.credentialEnv(ctx, name, env)
	if err != nil {
		return "", "", nil, err
	}
	ver, ok, err := e.activeVersion(ctx, cred.ID, env)
	if err != nil {
		return "", "", nil, err
	}
	kv, hasKey := ver.Key(store.KeyRoleOutboundRSA)
	if !ok || !hasKey {
		return "", "", nil, ErrKeyNotActive
	}
	pub, err := snapcrypto.ParsePublicKeyPEM([]byte(kv.PublicPEM))
	if err != nil {
		return "", "", nil, err
	}
	return publicBundle(cred.Name, env, kv.PublicPEM, pub)
}

// SetConnectionEnvironmentActive turns runtime traffic for one connection environment on or off.
//
// Purpose: Production goes live per service: each connection is activated once the bank approves that service.
// Inputs: ctx, alias, env, active, actor.
// Outputs: Updated connection, ErrNotAvailable, or ErrKeyNotActive when activating without outbound configuration.
func (e *Engine) SetConnectionEnvironmentActive(ctx context.Context, alias, env string, active bool, actor string) (store.ConnectionRecord, error) {
	if !validEnvironment(env) {
		return store.ConnectionRecord{}, fmt.Errorf("%w: environment must be sandbox or production", ErrInvalidRequest)
	}
	conn, err := e.store.GetConnectionByAlias(ctx, strings.ToLower(strings.TrimSpace(alias)))
	if errors.Is(err, store.ErrNotFound) {
		return store.ConnectionRecord{}, ErrNotAvailable
	}
	if err != nil {
		return store.ConnectionRecord{}, err
	}
	status, action := store.StatusUnconfigured, "CONNECTION_ENV_DEACTIVATED"
	if active {
		ver, ok, err := e.activeVersion(ctx, conn.CredentialID, env)
		if err != nil {
			return store.ConnectionRecord{}, err
		}
		if !ok || ver.OutboundClientKey == "" || outboundBaseURL(conn, ver, env) == "" {
			return store.ConnectionRecord{}, fmt.Errorf("%w: configure %s on credential %q first", ErrKeyNotActive, env, conn.CredentialName)
		}
		status, action = store.StatusActive, "CONNECTION_ENV_ACTIVATED"
	}
	if err := e.store.SetConnectionEnvStatus(ctx, conn.ID, env, status); err != nil {
		return store.ConnectionRecord{}, err
	}
	e.accel.invalidateAll()
	e.auditConnection(ctx, actor, action, conn.Alias, env)
	return e.store.GetConnectionByAlias(ctx, conn.Alias)
}

// SetConnectionBaseURL stores or clears a connection's own partner base URL for one environment.
//
// Purpose: Lets one service of a bank call a different host while sharing the bank's keys.
// Inputs: ctx, alias, env, baseURL (absolute http(s) URL, or "" to inherit the credential's).
// Outputs: Updated connection, ErrInvalidRequest, or ErrNotAvailable.
func (e *Engine) SetConnectionBaseURL(ctx context.Context, alias, env, baseURL string) (store.ConnectionRecord, error) {
	if !validEnvironment(env) {
		return store.ConnectionRecord{}, fmt.Errorf("%w: environment must be sandbox or production", ErrInvalidRequest)
	}
	clean := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if clean != "" {
		u, err := url.Parse(clean)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return store.ConnectionRecord{}, fmt.Errorf("%w: baseUrl must be an absolute http(s) URL", ErrInvalidRequest)
		}
	}
	alias = strings.ToLower(strings.TrimSpace(alias))
	if err := e.store.SetConnectionBaseURL(ctx, alias, env, clean); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.ConnectionRecord{}, ErrNotAvailable
		}
		return store.ConnectionRecord{}, err
	}
	e.accel.invalidateAll()
	return e.store.GetConnectionByAlias(ctx, alias)
}

// verifyScope identifies the envelope scope and algorithm of one inbound verification.
type verifyScope struct {
	tenantID    string
	credential  string
	environment string
	algorithm   string
	role        string
}

// verifyAgainstVersions checks an inbound signature against live versions, newest first.
//
// Purpose: Grace-period overlap across credential versions. Each distinct key is tried once per StringToSign; the
// first version whose key verifies is reported, so an old X-CLIENT-KEY or old key is attributed to the old version.
// Inputs: ctx, scope, candidates (versions holding scope.role), clientKey (header value), spec and in (canonical
// input; ClientKey is replaced per version when the header is absent), sigB64.
// Outputs: (matched credential version or 0, malformed Base64 signature, error).
func (e *Engine) verifyAgainstVersions(
	ctx context.Context,
	scope verifyScope,
	candidates []store.CredentialVersionRecord,
	clientKey string,
	spec canonical.Spec,
	in canonical.Input,
	sigB64 string,
) (int, bool, error) {
	stsByClient := map[string][]byte{}
	tried := map[string]bool{}
	for _, v := range candidates {
		kv, _ := v.Key(scope.role)
		ck := cmp.Or(clientKey, v.InboundClientKey)
		sts, ok := stsByClient[ck]
		if !ok {
			vin := in
			vin.ClientKey = ck
			built, _, err := canonical.BuildStringToSign(spec, vin)
			if err != nil {
				return 0, false, nil
			}
			sts, stsByClient[ck] = built, built
		}
		attempt := kv.ID + "\x00" + ck
		if tried[attempt] {
			continue
		}
		tried[attempt] = true
		var valid bool
		var err error
		switch scope.algorithm {
		case preset.AlgorithmHMACSHA512:
			aad := provider.ScopeAADForTenant(scope.tenantID, scope.credential, scope.environment, store.DirectionInbound, kv.KeyRole)
			valid, err = e.vault.VerifyHMACEnvelopeBase64(ctx, aad, kv.EncryptedEnvelope, sts, sigB64)
		case preset.AlgorithmRSASHA256PKCS1V15:
			pub, parseErr := snapcrypto.ParsePublicKeyPEM([]byte(kv.PublicPEM))
			if parseErr != nil {
				return 0, false, parseErr
			}
			valid, err = snapcrypto.VerifyRSASHA256Base64(pub, sts, sigB64)
		}
		if err != nil {
			if errors.Is(err, snapcrypto.ErrInvalidSignatureEncoding) {
				return 0, true, nil
			}
			return 0, false, err
		}
		if valid {
			return v.Version, false, nil
		}
	}
	return 0, false, nil
}

// auditCredential appends a secret-free administrative audit event for a credential.
//
// Purpose: Records configuration, rotation, policy changes, early retirement and extensions (`0 SECRET LOGGED`).
// Inputs: ctx, actor, action, name (credential), env, version, note (non-secret summary, e.g. the retire reason).
// Outputs: None; audit write failures do not undo the committed change.
func (e *Engine) auditCredential(ctx context.Context, actor, action, name, env string, version int, note string) {
	_ = e.store.AppendAuditEvent(ctx, store.AuditEventRecord{
		OccurredAt:      e.now(),
		Actor:           cmp.Or(strings.TrimSpace(actor), "admin"),
		Action:          action,
		ConnectionAlias: name,
		Environment:     env,
		Direction:       "ADMIN",
		MethodPath:      "credentials/" + name,
		KeyVersion:      version,
		Result:          "OK",
		ReasonCode:      diagnosis.ReasonOK,
		DiagnosisHint:   note,
	})
}

// auditConnection appends a secret-free administrative audit event for a connection environment.
//
// Purpose: Records per-connection activation changes.
// Inputs: ctx, actor, action, alias, env.
// Outputs: None.
func (e *Engine) auditConnection(ctx context.Context, actor, action, alias, env string) {
	_ = e.store.AppendAuditEvent(ctx, store.AuditEventRecord{
		OccurredAt:      e.now(),
		Actor:           cmp.Or(strings.TrimSpace(actor), "admin"),
		Action:          action,
		ConnectionAlias: alias,
		Environment:     env,
		Direction:       "ADMIN",
		MethodPath:      alias,
		Result:          "OK",
		ReasonCode:      diagnosis.ReasonOK,
	})
}
