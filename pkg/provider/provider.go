package provider

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rsa"
	"encoding/json/v2"
	"errors"
	"fmt"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
)

const (
	// ProviderLocalVault identifies the AES-256-GCM envelope vault bootstrapped from immutable environment variables.
	ProviderLocalVault = "local-vault"
	// ProviderAWSKMS identifies the AWS KMS / Floci customer-managed key envelope provider.
	ProviderAWSKMS = "aws-kms"
)

var (
	// ErrKeyNotFound indicates a ProviderKeyRef does not exist or has been destroyed.
	ErrKeyNotFound = errors.New("provider: key reference not found")
	// ErrKeyDisabled indicates a ProviderKeyRef was disabled or suspended.
	ErrKeyDisabled = errors.New("provider: key reference is disabled")
	// ErrUnsupportedProvider indicates SNAP_KMS_PROVIDER requested an unknown adapter.
	ErrUnsupportedProvider = errors.New("provider: unsupported kms provider")
)

// ProviderKeyRef is an immutable versioned reference to a KMS/Vault key object.
type ProviderKeyRef struct {
	Provider string `json:"provider"`
	KeyID    string `json:"keyId"`
	Version  string `json:"version"`
}

// String formats ProviderKeyRef as "provider:keyId:version".
//
// Purpose: Generates deterministic map keys and audit-safe key reference identifiers.
// Inputs: None.
// Outputs: Formatted reference string.
func (r ProviderKeyRef) String() string {
	return fmt.Sprintf("%s:%s:%s", r.Provider, r.KeyID, r.Version)
}

// Capabilities describes cryptographic features supported by a KMS/Vault provider adapter.
type Capabilities struct {
	ProviderName         string `json:"providerName"`
	SupportsRSASign      bool   `json:"supportsRsaSign"`
	SupportsHMACEnvelope bool   `json:"supportsHmacEnvelope"`
	MaxSecretBytes       int    `json:"maxSecretBytes"`
}

// HealthStatus reports read-only KMS Vault connectivity, seal state, and probe latency.
type HealthStatus struct {
	Provider  string `json:"provider"`
	KeyID     string `json:"keyId"`
	Sealed    bool   `json:"sealed"`
	LatencyMs int64  `json:"latencyMs"`
}

// CreateRSARequest carries parameters for generating a non-exportable RSA keypair inside a provider.
type CreateRSARequest struct {
	KeyID    string
	Version  string
	Bits     int
	ScopeAAD []byte
	// Escrow, when set, receives the PKCS#8 PEM before it is erased so the caller can seal an escrow copy
	// (Escrow mode). Nil keeps the key non-exportable. An error aborts key creation.
	Escrow func(privatePEM []byte) error
}

// CreatedRSAKey holds the wrapped private-key envelope and exportable public key metadata (zero raw private key!).
type CreatedRSAKey struct {
	Ref               ProviderKeyRef
	EncryptedEnvelope []byte
	PublicKeyPEM      []byte
	FingerprintSHA256 string
}

// ProvisionHMACRequest carries parameters for write-only envelope sealing of a 36B or 64B HMAC shared secret.
type ProvisionHMACRequest struct {
	KeyID       string
	Version     string
	SecretBytes []byte
	ScopeAAD    []byte
}

// ProvisionedHMACKey holds the KMS-wrapped AES-256-GCM envelope for an HMAC secret (zero plaintext retained).
type ProvisionedHMACKey struct {
	Ref               ProviderKeyRef
	EncryptedEnvelope []byte
}

// RuntimeProvider defines the runtime signing, MAC, and health probe interface (`PRD.md` §7).
type RuntimeProvider interface {
	SignRSA(ctx context.Context, ref ProviderKeyRef, digest [32]byte) ([]byte, error)
	MAC(ctx context.Context, ref ProviderKeyRef, message []byte) ([]byte, error)
	VerifyMAC(ctx context.Context, ref ProviderKeyRef, message, mac []byte) (bool, error)
	PublicKey(ctx context.Context, ref ProviderKeyRef) (*rsa.PublicKey, error)
	Health(ctx context.Context) (HealthStatus, error)
}

// KeyAdminProvider defines key generation, write-only HMAC provisioning, and key lifecycle operations (`PRD.md` §7).
type KeyAdminProvider interface {
	Capabilities(ctx context.Context) (Capabilities, error)
	CreateRSA(ctx context.Context, req CreateRSARequest) (CreatedRSAKey, error)
	ProvisionHMAC(ctx context.Context, req ProvisionHMACRequest) (ProvisionedHMACKey, error)
	Disable(ctx context.Context, ref ProviderKeyRef) error
	ScheduleDestroy(ctx context.Context, ref ProviderKeyRef) error
}

// EnvelopeProvider combines RuntimeProvider, KeyAdminProvider, and stateless PostgreSQL-backed envelope operations.
type EnvelopeProvider interface {
	RuntimeProvider
	KeyAdminProvider
	SignRSAEnvelope(ctx context.Context, aad, envelope []byte, digest [32]byte) ([]byte, error)
	SignHMACEnvelopeBase64(ctx context.Context, aad, envelope, message []byte) (string, error)
	VerifyHMACEnvelopeBase64(ctx context.Context, aad, envelope, message []byte, signatureBase64 string) (bool, error)
}

// EnvelopeRewrapProvider extends EnvelopeProvider with zero-downtime DEK unwrap and re-wrap primitives across KMS keys.
type EnvelopeRewrapProvider interface {
	EnvelopeProvider
	KEKID() string
	UnwrapEnvelopeDEK(ctx context.Context, aad []byte, rec snapcrypto.EnvelopeRecord) ([]byte, error)
	WrapEnvelopeDEK(ctx context.Context, aad, dek, ciphertext, payloadNonce []byte) ([]byte, error)
}

// RewrapEnvelopeJSON migrates an encrypted envelope's 32-byte DEK from source to target KMS key without mutating key material.
//
// Purpose: Powers seamless zero-downtime KMS key isolation upgrades (Shared -> Dedicated CMK) and downgrades (Dedicated -> Shared).
// Inputs: ctx (request context), aad (exact scope AAD), oldEnvelopeJSON (stored JSON envelope), source, target.
// Outputs: Re-wrapped JSON envelope bound to target.KEKID(), or error if AAD/authentication fails.
func RewrapEnvelopeJSON(ctx context.Context, aad, oldEnvelopeJSON []byte, source, target EnvelopeRewrapProvider) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if source == nil || target == nil {
		return nil, ErrUnsupportedProvider
	}
	var rec snapcrypto.EnvelopeRecord
	if err := json.Unmarshal(oldEnvelopeJSON, &rec); err != nil {
		return nil, fmt.Errorf("%w: invalid envelope json", snapcrypto.ErrEnvelopeAuthentication)
	}
	dek, err := source.UnwrapEnvelopeDEK(ctx, aad, rec)
	if err != nil {
		return nil, err
	}
	defer clear(dek)

	// Fail-closed integrity check: prove the unwrapped DEK authenticates the existing payload under aad before re-wrapping.
	verifiedPayload, err := snapcrypto.OpenPayloadWithDEK(dek, rec.PayloadNonce, aad, rec.Ciphertext)
	if err != nil {
		return nil, err
	}
	clear(verifiedPayload)

	return target.WrapEnvelopeDEK(ctx, aad, dek, rec.Ciphertext, rec.PayloadNonce)
}

// ScopeAAD constructs deterministic Additional Authenticated Data binding a key envelope to its exact SNAP scope.
//
// Purpose: Cryptographically prevents cross-partner, cross-environment (sandbox vs prod), or cross-direction key reuse.
// Inputs: connectionAlias, environment ("sandbox"|"production"), direction ("OUTBOUND"|"INBOUND"), keyRole.
// Outputs: Canonical UTF-8 AAD byte slice.
func ScopeAAD(connectionAlias, environment, direction, keyRole string) []byte {
	return fmt.Appendf(
		nil,
		"snapd:v1|conn=%s|env=%s|dir=%s|role=%s",
		connectionAlias, environment, direction, keyRole,
	)
}

// ScopeAADForTenant constructs deterministic Additional Authenticated Data bound to both tenantID and SNAP connection scope.
//
// Purpose: Enforces per-tenant AES-256-GCM cryptographic envelope isolation when multi-workspace tenants are active while preserving standalone default AAD compatibility.
// Inputs: tenantID (workspace partition ID), connectionAlias, environment, direction, keyRole.
// Outputs: Canonical UTF-8 AAD byte slice bound to tenant and connection scope.
func ScopeAADForTenant(tenantID, connectionAlias, environment, direction, keyRole string) []byte {
	if tenantID == "" || tenantID == "default" {
		return ScopeAAD(connectionAlias, environment, direction, keyRole)
	}
	return fmt.Appendf(
		nil,
		"snapd:v1|tenant=%s|conn=%s|env=%s|dir=%s|role=%s",
		tenantID, connectionAlias, environment, direction, keyRole,
	)
}

// Purpose: Apply identical generation, registration and key version rules across vaults.
// Inputs: Request context, key options, provider identity, scoped sealing and storage operations.
// Outputs: Public metadata and encrypted material only after successful sealing.
func createRSA(ctx context.Context, req CreateRSARequest, name string, seal func([]byte) ([]byte, error), register func(string, storedEntry)) (CreatedRSAKey, error) {
	if err := ctx.Err(); err != nil {
		return CreatedRSAKey{}, err
	}
	priv, err := snapcrypto.GenerateRSAKeyPair(cmp.Or(req.Bits, 2048))
	if err != nil {
		return CreatedRSAKey{}, err
	}
	key, err := packageRSA(priv, seal, req.Escrow)
	if err != nil {
		return CreatedRSAKey{}, err
	}
	key.Ref = ProviderKeyRef{Provider: name, KeyID: req.KeyID, Version: cmp.Or(req.Version, "1")}
	register(key.Ref.String(), storedEntry{aad: bytes.Clone(req.ScopeAAD), envelope: bytes.Clone(key.EncryptedEnvelope), pubKey: &priv.PublicKey})
	return key, nil
}

// Purpose: Encode RSA material, hand the private PEM to the optional escrow sealer, and erase it after sealing.
// Inputs: Generated key, a provider-bound envelope writer and an optional escrow sealer.
// Outputs: Encrypted PKCS8, public PEM and fingerprint, or an error.
func packageRSA(priv *rsa.PrivateKey, seal func([]byte) ([]byte, error), escrow func([]byte) error) (CreatedRSAKey, error) {
	pem, privateErr := snapcrypto.EncodePrivateKeyPKCS8PEM(priv)
	defer clear(pem)
	public, publicErr := snapcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	fp, fpErr := snapcrypto.PublicKeyFingerprintSHA256(&priv.PublicKey)
	if err := errors.Join(privateErr, publicErr, fpErr); err != nil {
		return CreatedRSAKey{}, err
	}
	envelope, err := seal(pem)
	if err != nil {
		return CreatedRSAKey{}, err
	}
	if escrow != nil {
		if err := escrow(pem); err != nil {
			return CreatedRSAKey{}, err
		}
	}
	return CreatedRSAKey{EncryptedEnvelope: envelope, PublicKeyPEM: public, FingerprintSHA256: fp}, nil
}
