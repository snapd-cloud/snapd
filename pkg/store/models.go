package store

import (
	"cmp"
	"context"
	"errors"
	"strings"
	"time"
)

type tenantContextKey struct{}

const (
	// DefaultTenantID is the implicit workspace partition used by standalone single-tenant snapd-core deployments.
	DefaultTenantID = "default"

	// EnvSandbox identifies the UAT / Sandbox bank integration slot (`snap_test_...`).
	EnvSandbox = "sandbox"
	// EnvProduction identifies the Live Production bank integration slot (`snap_live_...`).
	EnvProduction = "production"

	// DirectionOutbound identifies requests sent from our services to the Bank (`Us -> Bank`).
	DirectionOutbound = "OUTBOUND"
	// DirectionInbound identifies requests sent from the Bank to our endpoints (`Bank -> Us`).
	DirectionInbound = "INBOUND"

	// KeyRoleOutboundRSA identifies our outbound RSA private signing keypair (Bank holds our public PEM).
	KeyRoleOutboundRSA = "outbound_rsa"
	// KeyRoleOutboundHMAC identifies the outbound HMAC Client Secret issued by the Bank to us.
	KeyRoleOutboundHMAC = "outbound_hmac"
	// KeyRoleInboundBankRSAPub identifies the Bank's RSA Public Key PEM uploaded for inbound B2B verification.
	KeyRoleInboundBankRSAPub = "inbound_bank_rsa_pub"
	// KeyRoleInboundCallbackHMAC identifies our inbound Callback Client Secret shared with the Bank.
	KeyRoleInboundCallbackHMAC = "inbound_callback_hmac"

	// KeyStateActive indicates the primary active signing and verification key version.
	KeyStateActive = "ACTIVE"
	// KeyStateVerifyOnly indicates a rotated key version still accepted for inbound verification during the grace period.
	KeyStateVerifyOnly = "VERIFY_ONLY"
	// KeyStateRetired indicates an expired grace-period key version rejected by runtime operations.
	KeyStateRetired = "RETIRED"
	// MaxGraceHours caps every rotation grace window (30 days).
	MaxGraceHours = 720

	// StatusActive marks an active connection, environment slot, or App API Key.
	StatusActive = "ACTIVE"
	// StatusUnconfigured marks an environment slot that has not yet been provisioned with bank credentials.
	StatusUnconfigured = "UNCONFIGURED"
	// StatusPaused marks an integration paused via emergency freeze (`fail-closed`).
	StatusPaused = "PAUSED"
	// StatusRevoked marks a permanently revoked App API Key (`fail-closed`).
	StatusRevoked = "REVOKED"
)

// KeyRoles lists the four SNAP key roles in a stable order.
var KeyRoles = []string{KeyRoleOutboundRSA, KeyRoleOutboundHMAC, KeyRoleInboundBankRSAPub, KeyRoleInboundCallbackHMAC}

var (
	// ErrNotFound indicates a requested record does not exist in PostgreSQL.
	ErrNotFound = errors.New("store: record not found")
	// ErrConflict indicates a unique constraint collision (duplicate preset version, connection alias, or key hash).
	ErrConflict = errors.New("store: unique constraint conflict")
)

// WithTenant returns a derived context scoped to tenantID (defaulting to DefaultTenantID when empty).
//
// Purpose: Isolates multi-workspace queries when snapd-core is embedded inside a host control plane while remaining transparent in standalone mode.
// Inputs: ctx (parent context), tenantID (workspace partition identifier).
// Outputs: Derived context carrying normalized tenantID.
func WithTenant(ctx context.Context, tenantID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	clean := cmp.Or(strings.TrimSpace(tenantID), DefaultTenantID)
	return context.WithValue(ctx, tenantContextKey{}, clean)
}

// TenantFromContext extracts the active workspace partition ID from ctx, returning DefaultTenantID when unset.
//
// Purpose: Resolves the SQL tenant partition without requiring standalone OSS callers to configure multi-tenancy.
// Inputs: ctx (request context).
// Outputs: Non-empty tenant identifier string.
func TenantFromContext(ctx context.Context) string {
	if ctx == nil {
		return DefaultTenantID
	}
	if v, ok := ctx.Value(tenantContextKey{}).(string); ok && strings.TrimSpace(v) != "" {
		return v
	}
	return DefaultTenantID
}

// PresetRecord represents a persisted multi-version bank preset contribution in PostgreSQL.
type PresetRecord struct {
	ID                   string    `json:"id"`
	TenantID             string    `json:"tenantId,omitempty"`
	BankName             string    `json:"bankName"`
	Slug                 string    `json:"slug"`
	PaymentMethod        string    `json:"paymentMethod"`
	Version              string    `json:"version"`
	Description          string    `json:"description"`
	Status               string    `json:"status"`
	SourceType           string    `json:"sourceType"`
	SourceTitle          string    `json:"sourceTitle"`
	SourceURL            string    `json:"sourceUrl,omitempty"`
	SourceReference      string    `json:"sourceReference,omitempty"`
	Contributors         []string  `json:"contributors,omitempty"`
	LastChanged          time.Time `json:"lastChanged"`
	LatestChanges        string    `json:"latestChanges"`
	SchemaYAML           string    `json:"schemaYaml"`
	SchemaHash           string    `json:"schemaHash"`
	VerifiedVectorsCount int       `json:"verifiedVectorsCount"`
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
}

// ConnectionRecord represents a bank connection (e.g. alias "nobu-qris"): one bank, one payment method and one preset
// version, holding an immutable preset snapshot and pointing at the shared bank credential that signs for it.
type ConnectionRecord struct {
	ID                  string    `json:"id"`
	TenantID            string    `json:"tenantId,omitempty"`
	Alias               string    `json:"alias"`
	CredentialID        string    `json:"credentialId"`
	CredentialName      string    `json:"credential"`
	BankSlug            string    `json:"bankSlug"`
	BankName            string    `json:"bankName"`
	PaymentMethod       string    `json:"paymentMethod"`
	PresetVersion       string    `json:"presetVersion"`
	ProfileYAMLSnapshot string    `json:"-"`
	ProfileHashSHA256   string    `json:"profileHashSha256"`
	SandboxStatus       string    `json:"sandboxStatus"`
	ProdStatus          string    `json:"prodStatus"`
	Status              string    `json:"status"`
	AntiReplayWindowSec int       `json:"antiReplayWindowSec"`
	SandboxBaseURL      string    `json:"sandboxBaseUrl,omitempty"`
	ProductionBaseURL   string    `json:"productionBaseUrl,omitempty"`
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

// BaseURLOverride returns the connection's own partner base URL for environment, or "" to inherit the credential's.
//
// Purpose: Lets one service of a bank call a different host while sharing the bank's keys.
// Inputs: environment ("sandbox"|"production").
// Outputs: Override URL or empty string.
func (c ConnectionRecord) BaseURLOverride(environment string) string {
	if environment == EnvProduction {
		return c.ProductionBaseURL
	}
	return c.SandboxBaseURL
}

// BankCredentialRecord is one bank's set of 4-leg credentials, shared by every connection that points at it.
type BankCredentialRecord struct {
	ID                   string    `json:"id"`
	TenantID             string    `json:"tenantId,omitempty"`
	Name                 string    `json:"name"`
	BankSlug             string    `json:"bankSlug"`
	BankName             string    `json:"bankName"`
	Description          string    `json:"description,omitempty"`
	SandboxGraceHours    *int      `json:"sandboxGraceHours"`
	ProductionGraceHours *int      `json:"productionGraceHours"`
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
}

// GraceOverride returns the credential's rotation grace override for environment.
//
// Purpose: Resolves the per-integration override before falling back to the workspace default.
// Inputs: environment ("sandbox"|"production").
// Outputs: Hours, or nil when the credential follows the default.
func (c BankCredentialRecord) GraceOverride(environment string) *int {
	if environment == EnvProduction {
		return c.ProductionGraceHours
	}
	return c.SandboxGraceHours
}

// CredentialVersionRecord is one immutable bundle of a credential environment: identifiers plus one key per role.
// Rotating any component writes a new version; the previous one stays VERIFY_ONLY until VerifyUntil.
type CredentialVersionRecord struct {
	ID                   string                      `json:"id"`
	CredentialID         string                      `json:"credentialId"`
	Environment          string                      `json:"environment"`
	Version              int                         `json:"version"`
	State                string                      `json:"state"`
	OutboundBaseURL      string                      `json:"outboundBaseUrl"`
	OutboundClientKey    string                      `json:"outboundClientKey"`
	OutboundPartnerID    string                      `json:"outboundPartnerId"`
	PartnerCode          string                      `json:"partnerCode,omitempty"`
	InboundClientKey     string                      `json:"inboundClientKey"`
	InboundPartnerID     string                      `json:"inboundPartnerId,omitempty"`
	OutboundRSAKeyID     string                      `json:"-"`
	OutboundHMACKeyID    string                      `json:"-"`
	InboundBankKeyID     string                      `json:"-"`
	InboundCallbackKeyID string                      `json:"-"`
	Keys                 map[string]KeyVersionRecord `json:"keys"`
	ChangedComponents    []string                    `json:"changedComponents"`
	CreatedBy            string                      `json:"createdBy,omitempty"`
	CreatedAt            time.Time                   `json:"createdAt"`
	SupersededAt         *time.Time                  `json:"supersededAt,omitzero"`
	VerifyUntil          *time.Time                  `json:"verifyUntil,omitzero"`
	RetiredAt            *time.Time                  `json:"retiredAt,omitzero"`
	RetiredBy            string                      `json:"retiredBy,omitempty"`
	RetireReason         string                      `json:"retireReason,omitempty"`
}

// KeyID returns the key_versions id this version uses for role, or "" when the slot is empty.
//
// Purpose: Maps the four SNAP key roles onto the version's key columns.
// Inputs: role (one of the KeyRole* constants).
// Outputs: Key id or empty string.
func (v CredentialVersionRecord) KeyID(role string) string {
	switch role {
	case KeyRoleOutboundRSA:
		return v.OutboundRSAKeyID
	case KeyRoleOutboundHMAC:
		return v.OutboundHMACKeyID
	case KeyRoleInboundBankRSAPub:
		return v.InboundBankKeyID
	case KeyRoleInboundCallbackHMAC:
		return v.InboundCallbackKeyID
	}
	return ""
}

// SetKeyID points role at keyID on this version.
//
// Purpose: Lets rotation replace exactly the roles that changed.
// Inputs: role (KeyRole* constant), keyID (key_versions id).
// Outputs: None; unknown roles are ignored.
func (v *CredentialVersionRecord) SetKeyID(role, keyID string) {
	switch role {
	case KeyRoleOutboundRSA:
		v.OutboundRSAKeyID = keyID
	case KeyRoleOutboundHMAC:
		v.OutboundHMACKeyID = keyID
	case KeyRoleInboundBankRSAPub:
		v.InboundBankKeyID = keyID
	case KeyRoleInboundCallbackHMAC:
		v.InboundCallbackKeyID = keyID
	}
}

// Key returns the loaded key material for role.
//
// Purpose: Gives runtime signing and verification the key of this exact version.
// Inputs: role (KeyRole* constant).
// Outputs: (KeyVersionRecord, true) when the slot is filled.
func (v CredentialVersionRecord) Key(role string) (KeyVersionRecord, bool) {
	kv, ok := v.Keys[role]
	return kv, ok && kv.ID != ""
}

// Live reports whether the version is still accepted at refNow (ACTIVE, or VERIFY_ONLY before VerifyUntil).
//
// Purpose: Applies the grace deadline in memory so cached versions expire exactly on time.
// Inputs: refNow (engine clock).
// Outputs: true while the version may verify inbound requests.
func (v CredentialVersionRecord) Live(refNow time.Time) bool {
	return v.State == KeyStateActive ||
		(v.State == KeyStateVerifyOnly && v.VerifyUntil != nil && v.VerifyUntil.After(refNow.UTC()))
}

// KeyVersionRecord stores one KMS-wrapped envelope or peer public PEM. Its lifecycle lives on the credential
// versions that reference it.
type KeyVersionRecord struct {
	ID                string    `json:"id"`
	CredentialID      string    `json:"credentialId"`
	Environment       string    `json:"environment"`
	KeyRole           string    `json:"keyRole"`
	Version           int       `json:"version"`
	Provider          string    `json:"provider"`
	EncryptedEnvelope []byte    `json:"-"`
	PublicPEM         string    `json:"publicPem,omitempty"`
	FingerprintSHA256 string    `json:"fingerprintSha256,omitempty"`
	CreatedAt         time.Time `json:"createdAt"`
	// Escrow is written alongside the key version on insert and is never read back through this record.
	Escrow *EscrowSeal `json:"-"`
}

// CredentialUsageRecord counts successful runtime calls that matched one credential version.
type CredentialUsageRecord struct {
	Version  int       `json:"version"`
	Action   string    `json:"action"`
	Count    int64     `json:"count"`
	LastSeen time.Time `json:"lastSeen"`
}

// TenantKeyEnvelopeRecord joins a live key_versions row with its credential scope for KMS DEK re-wrapping.
type TenantKeyEnvelopeRecord struct {
	KeyVersionID      string
	TenantID          string
	CredentialID      string
	ScopeName         string
	Environment       string
	KeyRole           string
	Version           int
	Provider          string
	EncryptedEnvelope []byte
}

// AppAPIKeyRecord represents a SHA-256-hashed scoped application Bearer API key (`snap_test_...` or `snap_live_...`).
type AppAPIKeyRecord struct {
	ID                 string     `json:"id"`
	TenantID           string     `json:"tenantId,omitempty"`
	Name               string     `json:"name"`
	KeyPrefix          string     `json:"keyPrefix"`
	KeyHashSHA256      string     `json:"-"`
	Environment        string     `json:"environment"`
	AllowedConnections []string   `json:"allowedConnections,omitempty"`
	AllowedDirections  []string   `json:"allowedDirections,omitempty"`
	Status             string     `json:"status"`
	LastUsedAt         *time.Time `json:"lastUsedAt,omitzero"`
	CreatedAt          time.Time  `json:"createdAt"`
	// CreatedBy is empty for keys issued before it was recorded.
	CreatedBy string `json:"createdBy,omitempty"`
}

// AuditEventRecord stores an append-only, secret-free (`0 SECRET LOGGED`) operational or cryptographic event.
type AuditEventRecord struct {
	ID              string    `json:"id"`
	TenantID        string    `json:"tenantId,omitempty"`
	OccurredAt      time.Time `json:"occurredAt"`
	AppAPIKeyID     *string   `json:"appApiKeyId,omitzero"`
	Actor           string    `json:"actor"`
	Action          string    `json:"action"`
	ConnectionAlias string    `json:"connectionAlias"`
	Environment     string    `json:"environment"`
	Direction       string    `json:"direction"`
	MethodPath      string    `json:"methodPath"`
	KeyVersion      int       `json:"keyVersion,omitzero"`
	Result          string    `json:"result"`
	ReasonCode      string    `json:"reasonCode"`
	DiagnosisHint   string    `json:"diagnosisHint,omitempty"`
	LatencyMs       int64     `json:"latencyMs"`
}

// AuditQuery selects one page of a tenant's audit events.
type AuditQuery struct {
	// ConnectionAlias limits the page to one connection or credential; "" means all.
	ConnectionAlias string
	// AdminOnly leaves out sign and verify calls.
	AdminOnly bool
	// FailedOnly keeps only events whose result is neither OK (signing and changes) nor VALID (verification).
	FailedOnly bool
	// Before is the ID of the last event of the previous page; "" starts at the newest event.
	Before string
	Limit  int
}
