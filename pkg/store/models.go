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
	// KeyStateRevoked indicates an emergency-revoked key version immediately rejected by all runtime operations.
	KeyStateRevoked = "REVOKED"

	// StatusActive marks an active connection, environment slot, or App API Key.
	StatusActive = "ACTIVE"
	// StatusUnconfigured marks an environment slot that has not yet been provisioned with bank credentials.
	StatusUnconfigured = "UNCONFIGURED"
	// StatusPaused marks an integration paused via emergency freeze (`fail-closed`).
	StatusPaused = "PAUSED"
	// StatusRevoked marks a permanently revoked App API Key (`fail-closed`).
	StatusRevoked = "REVOKED"
)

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

// ConnectionRecord represents a bank connection (e.g. alias "nobu-qris") holding an immutable preset snapshot and dual env slots.
type ConnectionRecord struct {
	ID                  string    `json:"id"`
	TenantID            string    `json:"tenantId,omitempty"`
	Alias               string    `json:"alias"`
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
	RotationGraceHours  int       `json:"rotationGraceHours"`
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

// PartnerEndpointRecord stores non-secret partner endpoint coordinates per (connection, environment).
type PartnerEndpointRecord struct {
	ID                string    `json:"id"`
	ConnectionID      string    `json:"connectionId"`
	Environment       string    `json:"environment"`
	OutboundBaseURL   string    `json:"outboundBaseUrl"`
	OutboundClientKey string    `json:"outboundClientKey"`
	OutboundPartnerID string    `json:"outboundPartnerId"`
	PartnerCode       string    `json:"partnerCode,omitempty"`
	InboundClientKey  string    `json:"inboundClientKey"`
	InboundPartnerID  string    `json:"inboundPartnerId,omitempty"`
	UpdatedAt         time.Time `json:"updatedAt"`
}

// KeyVersionRecord stores a KMS-wrapped envelope or peer public PEM version with rotation grace metadata.
type KeyVersionRecord struct {
	ID                string     `json:"id"`
	ConnectionID      string     `json:"connectionId"`
	Environment       string     `json:"environment"`
	KeyRole           string     `json:"keyRole"`
	Version           int        `json:"version"`
	Provider          string     `json:"provider"`
	EncryptedEnvelope []byte     `json:"-"`
	PublicPEM         string     `json:"publicPem,omitempty"`
	FingerprintSHA256 string     `json:"fingerprintSha256,omitempty"`
	State             string     `json:"state"`
	VerifyUntil       *time.Time `json:"verifyUntil,omitzero"`
	CreatedAt         time.Time  `json:"createdAt"`
}

// TenantKeyEnvelopeRecord joins a live key_versions row with its owning connection metadata for KMS DEK re-wrapping.
type TenantKeyEnvelopeRecord struct {
	KeyVersionID      string
	TenantID          string
	ConnectionID      string
	ConnectionAlias   string
	Environment       string
	KeyRole           string
	Version           int
	Provider          string
	EncryptedEnvelope []byte
	State             string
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
