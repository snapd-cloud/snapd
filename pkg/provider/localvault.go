package provider

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"strings"
	"sync"
	"time"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
)

type storedEntry struct {
	aad      []byte
	envelope []byte
	pubKey   *rsa.PublicKey
	disabled bool
}

// LocalVault implements EnvelopeProvider using AES-256-GCM envelope encryption bootstrapped from immutable env vars.
type LocalVault struct {
	providerName string
	sealer       *snapcrypto.EnvelopeSealer

	mu      sync.RWMutex
	entries map[string]storedEntry
}

// NewLocalVaultFromEnv constructs a LocalVault from immutable SNAP_KMS_PROVIDER, SNAP_KMS_KEY_ID, and master key strings.
//
// Purpose: Bootstraps KMS envelope encryption at daemon startup from 64-hex or Base64 32-byte master key material.
// Inputs: providerName (must be "" or "local-vault"), keyID (immutable KEK ID), rawMasterKey (64-hex or Base64 32B key).
// Outputs: *LocalVault ready for runtime and admin operations, or error on invalid provider or master key.
func NewLocalVaultFromEnv(providerName, keyID, rawMasterKey string) (*LocalVault, error) {
	normProvider := cmp.Or(strings.TrimSpace(providerName), ProviderLocalVault)
	if normProvider != ProviderLocalVault {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedProvider, normProvider)
	}

	masterBytes, err := decodeMasterKey(rawMasterKey)
	if err != nil {
		return nil, err
	}
	defer clear(masterBytes)

	return newLocalVault(normProvider, keyID, masterBytes)
}

// Purpose: Initialize an isolated local vault from decoded key bytes.
// Inputs: Local provider identity, key identifier and validated key material.
// Outputs: Vault or master key validation error.
func newLocalVault(normProvider, keyID string, masterBytes []byte) (*LocalVault, error) {
	sealer, err := snapcrypto.NewEnvelopeSealer(cmp.Or(strings.TrimSpace(keyID), "local-kek-v1"), masterBytes)
	if err != nil {
		return nil, err
	}
	return &LocalVault{
		providerName: normProvider,
		sealer:       sealer,
		entries:      make(map[string]storedEntry),
	}, nil
}

// decodeMasterKey parses a 32-byte AES-256 master key from either 64-char hex or Base64 encoding.
//
// Purpose: Accepts standard hex or Base64 SNAP_KMS_MASTER_KEY values configured in Docker Compose or Kubernetes secrets.
// Inputs: raw (trimmed string from environment).
// Outputs: 32-byte master key slice, or ErrInvalidMasterKey.
func decodeMasterKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 64 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == snapcrypto.AES256KeySize {
			return decoded, nil
		}
	}
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == snapcrypto.AES256KeySize {
		return decoded, nil
	}
	return nil, snapcrypto.ErrInvalidMasterKey
}

// KEKID returns the immutable master key identifier configured on this LocalVault.
//
// Purpose: Identifies which KMS/Vault KEK owns envelopes sealed by this LocalVault instance.
// Inputs: None.
// Outputs: Master key identifier string.
func (v *LocalVault) KEKID() string {
	return v.sealer.KEKID()
}

// UnwrapEnvelopeDEK decrypts the 32-byte DEK from a Version 1 LocalVault EnvelopeRecord under expected scope AAD.
//
// Purpose: Implements EnvelopeRewrapProvider.UnwrapEnvelopeDEK for zero-downtime KMS key migrations.
// Inputs: ctx (request context), aad (scope AAD bytes), rec (EnvelopeRecord).
// Outputs: 32-byte DEK (caller must clear), or error on context cancellation or authentication failure.
func (v *LocalVault) UnwrapEnvelopeDEK(ctx context.Context, aad []byte, rec snapcrypto.EnvelopeRecord) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return v.sealer.UnwrapDEK(aad, rec)
}

// WrapEnvelopeDEK wraps an existing 32-byte DEK under this LocalVault's master KEK and marshals the updated EnvelopeRecord.
//
// Purpose: Implements EnvelopeRewrapProvider.WrapEnvelopeDEK for zero-downtime KMS key migrations.
// Inputs: ctx (request context), aad (scope AAD), dek (32B DEK), ciphertext, payloadNonce.
// Outputs: JSON-encoded EnvelopeRecord bytes bound to v.KEKID(), or error.
func (v *LocalVault) WrapEnvelopeDEK(ctx context.Context, aad, dek, ciphertext, payloadNonce []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rec, err := v.sealer.WrapDEK(aad, dek, ciphertext, payloadNonce)
	if err != nil {
		return nil, err
	}
	return json.Marshal(rec)
}

// Capabilities reports LocalVault's RSA and arbitrary-length HMAC envelope capabilities.
//
// Purpose: Satisfies KeyAdminProvider capability discovery.
// Inputs: ctx (request context).
// Outputs: Capabilities struct and nil error (or context cancellation error).
func (v *LocalVault) Capabilities(ctx context.Context) (Capabilities, error) {
	if err := ctx.Err(); err != nil {
		return Capabilities{}, err
	}
	return Capabilities{
		ProviderName:         v.providerName,
		SupportsRSASign:      true,
		SupportsHMACEnvelope: true,
		MaxSecretBytes:       256,
	}, nil
}

// Health executes a self-seal/open round-trip probe against the master KEK to verify KMS readiness and latency.
//
// Purpose: Implements fail-closed KMS health verification (`KMS SEALED`) for `/healthz` and read-only status reporting.
// Inputs: ctx (request context).
// Outputs: HealthStatus with measured LatencyMs, or error if envelope self-check fails.
func (v *LocalVault) Health(ctx context.Context) (HealthStatus, error) {
	if err := ctx.Err(); err != nil {
		return HealthStatus{}, err
	}
	return v.probe(v.sealer.Open)
}

// Purpose: Verify the local sealer round trip before reporting readiness.
// Inputs: Vault-bound unsealing operation.
// Outputs: Health metadata or probe error.
func (v *LocalVault) probe(open func([]byte, snapcrypto.EnvelopeRecord) ([]byte, error)) (HealthStatus, error) {
	start := time.Now()
	probeAAD := []byte("snapd:healthz-probe")
	probePayload := []byte("ok")
	rec, err := v.sealer.Seal(probeAAD, probePayload)
	if err != nil {
		return HealthStatus{}, err
	}
	opened, err := open(probeAAD, rec)
	if err != nil || string(opened) != "ok" {
		return HealthStatus{}, fmt.Errorf("provider: kms self-test failed: %w", err)
	}
	return HealthStatus{
		Provider:  v.providerName,
		KeyID:     v.sealer.KEKID(),
		Sealed:    true,
		LatencyMs: time.Since(start).Milliseconds(),
	}, nil
}

// CreateRSA generates a non-exportable RSA keypair, seals its PKCS#8 bytes in an AES-256-GCM envelope, and returns its SPKI PEM.
//
// Purpose: Implements 1-click RSA key generation where raw private key material never escapes the provider boundary.
// Inputs: ctx (request context), req (CreateRSARequest specifying bit size and ScopeAAD).
// Outputs: CreatedRSAKey containing ProviderKeyRef, wrapped envelope, public PEM, and SHA-256 SPKI fingerprint.
func (v *LocalVault) CreateRSA(ctx context.Context, req CreateRSARequest) (CreatedRSAKey, error) {
	return createRSA(ctx, req, v.providerName, func(raw []byte) ([]byte, error) { return v.sealer.SealJSON(req.ScopeAAD, raw) }, func(id string, entry storedEntry) {
		v.mu.Lock()
		defer v.mu.Unlock()
		v.entries[id] = entry
	})

}

// ProvisionHMAC seals a raw 36-byte UUID or 64-byte shared secret inside a scope-bound AES-256-GCM envelope.
//
// Purpose: Stores partner Client Secrets write-only without padding, hashing, or hex-decoding raw bytes.
// Inputs: ctx (request context), req (ProvisionHMACRequest with raw SecretBytes and ScopeAAD).
// Outputs: ProvisionedHMACKey containing ProviderKeyRef and EncryptedEnvelope bytes.
func (v *LocalVault) ProvisionHMAC(ctx context.Context, req ProvisionHMACRequest) (ProvisionedHMACKey, error) {
	if err := ctx.Err(); err != nil {
		return ProvisionedHMACKey{}, err
	}
	envBytes, err := v.sealer.SealJSON(req.ScopeAAD, req.SecretBytes)
	if err != nil {
		return ProvisionedHMACKey{}, err
	}
	ref := ProviderKeyRef{
		Provider: v.providerName,
		KeyID:    req.KeyID,
		Version:  cmp.Or(req.Version, "1"),
	}

	v.mu.Lock()
	v.entries[ref.String()] = storedEntry{
		aad:      append([]byte(nil), req.ScopeAAD...),
		envelope: envBytes,
	}
	v.mu.Unlock()

	return ProvisionedHMACKey{
		Ref:               ref,
		EncryptedEnvelope: envBytes,
	}, nil
}

// SignRSA signs a precomputed 32-byte SHA-256 digest using an in-memory registered ProviderKeyRef.
//
// Purpose: Implements RuntimeProvider.SignRSA for registered key references.
// Inputs: ctx (request context), ref (ProviderKeyRef), digest ([32]byte SHA-256 digest).
// Outputs: Raw RSASSA-PKCS1-v1_5 signature bytes, or error if key is missing/disabled.
func (v *LocalVault) SignRSA(ctx context.Context, ref ProviderKeyRef, digest [32]byte) ([]byte, error) {
	entry, err := v.lookupActiveEntry(ref)
	if err != nil {
		return nil, err
	}
	return v.SignRSAEnvelope(ctx, entry.aad, entry.envelope, digest)
}

// SignRSAEnvelope unwraps an RSA private key envelope in memory under aad, signs digest, and zeroes plaintext bytes.
//
// Purpose: Stateless database-backed RSA signing allowing horizontal runtime scaling without shared memory state.
// Inputs: ctx (request context), aad (scope AAD bytes), envelope (sealed JSON bytes), digest ([32]byte SHA-256 digest).
// Outputs: Raw RSASSA-PKCS1-v1_5 signature bytes, or error if AAD/envelope verification fails.
func (v *LocalVault) SignRSAEnvelope(ctx context.Context, aad, envelope []byte, digest [32]byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pkcs8PEM, err := v.sealer.OpenJSON(aad, envelope)
	if err != nil {
		return nil, err
	}
	defer clear(pkcs8PEM)

	priv, err := snapcrypto.ParsePrivateKeyPEM(pkcs8PEM)
	if err != nil {
		return nil, err
	}
	return snapcrypto.SignRSASHA256Digest(priv, digest)
}

// MAC computes a raw 64-byte HMAC-SHA512 tag over message using an in-memory registered ProviderKeyRef.
//
// Purpose: Implements RuntimeProvider.MAC without exposing secret material.
// Inputs: ctx (request context), ref (ProviderKeyRef), message (canonical StringToSign bytes).
// Outputs: 64-byte raw HMAC-SHA512 tag, or error if key is missing/disabled.
func (v *LocalVault) MAC(ctx context.Context, ref ProviderKeyRef, message []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entry, err := v.lookupActiveEntry(ref)
	if err != nil {
		return nil, err
	}
	secret, err := v.sealer.OpenJSON(entry.aad, entry.envelope)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	return snapcrypto.SignHMACSHA512(secret, message)
}

// VerifyMAC verifies a raw 64-byte HMAC-SHA512 tag in constant time using an in-memory registered ProviderKeyRef.
//
// Purpose: Implements RuntimeProvider.VerifyMAC without exposing secret material.
// Inputs: ctx (request context), ref (ProviderKeyRef), message (canonical bytes), mac (expected raw MAC bytes).
// Outputs: (true, nil) if valid, (false, nil) on mismatch, or error if key is missing/disabled.
func (v *LocalVault) VerifyMAC(ctx context.Context, ref ProviderKeyRef, message, mac []byte) (bool, error) {
	expected, err := v.MAC(ctx, ref, message)
	if err != nil {
		return false, err
	}
	return hmac.Equal(expected, mac), nil
}

// SignHMACEnvelopeBase64 unwraps a sealed HMAC secret under aad, computes HMAC-SHA512 Base64, and zeroes plaintext bytes.
//
// Purpose: Stateless database-backed HMAC signing supporting both 36-byte UUID and 64-byte partner secrets.
// Inputs: ctx (request context), aad (scope AAD), envelope (sealed JSON), message (canonical StringToSign bytes).
// Outputs: Standard Base64 X-SIGNATURE string, or error if AAD authentication fails.
func (v *LocalVault) SignHMACEnvelopeBase64(ctx context.Context, aad, envelope, message []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	secret, err := v.sealer.OpenJSON(aad, envelope)
	if err != nil {
		return "", err
	}
	defer clear(secret)
	return snapcrypto.SignHMACSHA512Base64(secret, message)
}

// VerifyHMACEnvelopeBase64 unwraps a sealed HMAC secret under aad, verifies X-SIGNATURE in constant time, and zeroes plaintext.
//
// Purpose: Stateless database-backed inbound webhook/callback verification across ACTIVE and VERIFY_ONLY keys.
// Inputs: ctx (request context), aad (scope AAD), envelope (sealed JSON), message (canonical bytes), signatureBase64.
// Outputs: (true, nil) if valid, (false, nil) on mismatch, or error on AAD failure / malformed Base64.
func (v *LocalVault) VerifyHMACEnvelopeBase64(ctx context.Context, aad, envelope, message []byte, signatureBase64 string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	secret, err := v.sealer.OpenJSON(aad, envelope)
	if err != nil {
		return false, err
	}
	defer clear(secret)
	return snapcrypto.VerifyHMACSHA512Base64(secret, message, signatureBase64)
}

// PublicKey returns the cached *rsa.PublicKey for an in-memory registered RSA ProviderKeyRef.
//
// Purpose: Implements RuntimeProvider.PublicKey lookup.
// Inputs: ctx (request context), ref (ProviderKeyRef).
// Outputs: *rsa.PublicKey, or ErrKeyNotFound / ErrKeyDisabled.
func (v *LocalVault) PublicKey(ctx context.Context, ref ProviderKeyRef) (*rsa.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entry, err := v.lookupActiveEntry(ref)
	if err != nil {
		return nil, err
	}
	if entry.pubKey == nil {
		return nil, ErrKeyNotFound
	}
	return entry.pubKey, nil
}

// Disable marks an in-memory registered ProviderKeyRef as disabled so subsequent runtime calls fail closed.
//
// Purpose: Implements emergency key suspension on LocalVault references.
// Inputs: ctx (request context), ref (ProviderKeyRef).
// Outputs: nil on success, or ErrKeyNotFound.
func (v *LocalVault) Disable(ctx context.Context, ref ProviderKeyRef) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	entry, ok := v.entries[ref.String()]
	if !ok {
		return ErrKeyNotFound
	}
	entry.disabled = true
	v.entries[ref.String()] = entry
	return nil
}

// ScheduleDestroy permanently removes an in-memory registered ProviderKeyRef and zeroes its cached envelope slice.
//
// Purpose: Implements key destruction after retirement or revocation.
// Inputs: ctx (request context), ref (ProviderKeyRef).
// Outputs: nil on success, or ErrKeyNotFound.
func (v *LocalVault) ScheduleDestroy(ctx context.Context, ref ProviderKeyRef) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	entry, ok := v.entries[ref.String()]
	if !ok {
		return ErrKeyNotFound
	}
	clear(entry.envelope)
	delete(v.entries, ref.String())
	return nil
}

// lookupActiveEntry retrieves a non-disabled storedEntry from the in-memory reference map.
//
// Purpose: Internal concurrency-safe helper enforcing fail-closed checks on disabled or destroyed keys.
// Inputs: ref (ProviderKeyRef).
// Outputs: storedEntry, or ErrKeyNotFound / ErrKeyDisabled.
func (v *LocalVault) lookupActiveEntry(ref ProviderKeyRef) (storedEntry, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	entry, ok := v.entries[ref.String()]
	if !ok {
		return storedEntry{}, ErrKeyNotFound
	}
	if entry.disabled {
		return storedEntry{}, ErrKeyDisabled
	}
	return entry, nil
}
