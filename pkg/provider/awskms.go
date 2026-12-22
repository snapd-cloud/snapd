package provider

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
)

// AWSKMSConfig configures the AWS KMS / Floci JSON-RPC 1.1 envelope encryption adapter.
type AWSKMSConfig struct {
	EndpointURL     string
	Region          string
	KeyID           string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	HTTPClient      *http.Client
}

// AWSKMSKeyMetadata captures customer master key metadata returned by TrentService.CreateKey and DescribeKey.
type AWSKMSKeyMetadata struct {
	KeyID       string `json:"KeyId"`
	ARN         string `json:"Arn"`
	Description string `json:"Description"`
	Enabled     bool   `json:"Enabled"`
	KeyState    string `json:"KeyState"`
}

// AWSKMSVault implements EnvelopeRewrapProvider backed by AWS KMS or Floci (`TrentService.*` over SigV4 HTTP).
type AWSKMSVault struct {
	endpointURL     string
	hostHeader      string
	canonicalPath   string
	canonicalQuery  string
	region          string
	keyID           string
	accessKeyID     string
	secretAccessKey string
	sessionToken    string
	httpClient      *http.Client

	mu      sync.RWMutex
	entries map[string]storedEntry
}

// NewAWSKMSVault constructs an AWSKMSVault client with a pooled HTTP transport. Unwrapped DEKs and private keys are never cached.
//
// Purpose: Initializes stateless AWS KMS / Floci envelope encryption supporting 36B UUID secrets, 64B secrets, and RSA-2048 keys.
// Inputs: cfg (AWSKMSConfig with non-empty KeyID and optional custom EndpointURL for Floci/VPC endpoints).
// Outputs: *AWSKMSVault ready for runtime and admin operations, or error if KeyID or EndpointURL is invalid.
func NewAWSKMSVault(cfg AWSKMSConfig) (*AWSKMSVault, error) {
	keyID := strings.TrimSpace(cfg.KeyID)
	if keyID == "" {
		return nil, snapcrypto.ErrInvalidMasterKey
	}
	region := cmp.Or(strings.TrimSpace(cfg.Region), "ap-southeast-3")
	rawEndpoint := cmp.Or(strings.TrimSpace(cfg.EndpointURL), fmt.Sprintf("https://kms.%s.amazonaws.com/", region))
	parsedURL, err := url.Parse(rawEndpoint)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return nil, fmt.Errorf("provider: invalid aws kms endpoint url %q", rawEndpoint)
	}
	canonPath := parsedURL.EscapedPath()
	if canonPath == "" {
		canonPath = "/"
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        256,
				MaxIdleConnsPerHost: 256,
				MaxConnsPerHost:     0,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}

	return &AWSKMSVault{
		endpointURL:     parsedURL.String(),
		hostHeader:      parsedURL.Host,
		canonicalPath:   canonPath,
		canonicalQuery:  parsedURL.RawQuery,
		region:          region,
		keyID:           keyID,
		accessKeyID:     cmp.Or(strings.TrimSpace(cfg.AccessKeyID), "test"),
		secretAccessKey: cmp.Or(strings.TrimSpace(cfg.SecretAccessKey), "test"),
		sessionToken:    strings.TrimSpace(cfg.SessionToken),
		httpClient:      httpClient,
		entries:         make(map[string]storedEntry),
	}, nil
}

// NewAWSKMSVaultFromEnv constructs an AWSKMSVault from standard SNAP_KMS_* and AWS_* environment variables.
//
// Purpose: Bootstraps AWS KMS / Floci integration in Docker, Kubernetes, or Modalbox from immutable environment variables.
// Inputs: None (reads SNAP_KMS_KEY_ID, AWS_ENDPOINT_URL, SNAP_AWS_KMS_ENDPOINT, AWS_REGION, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN).
// Outputs: *AWSKMSVault instance, or error if SNAP_KMS_KEY_ID or endpoint configuration is invalid.
func NewAWSKMSVaultFromEnv() (*AWSKMSVault, error) {
	return NewAWSKMSVault(awsKMSConfigFromEnv(os.Getenv, os.Getenv("SNAP_KMS_KEY_ID")))
}

// awsKMSConfigFromEnv reads the AWS endpoint, region and credentials shared by the runtime and escrow keys.
//
// Purpose: One place for the AWS_* and SNAP_AWS_KMS_ENDPOINT lookups.
// Inputs: getenv (environment lookup), keyID (the CMK this client will use).
// Outputs: AWSKMSConfig.
func awsKMSConfigFromEnv(getenv func(string) string, keyID string) AWSKMSConfig {
	return AWSKMSConfig{
		EndpointURL: cmp.Or(
			strings.TrimSpace(getenv("SNAP_AWS_KMS_ENDPOINT")),
			strings.TrimSpace(getenv("AWS_ENDPOINT_URL_KMS")),
			strings.TrimSpace(getenv("AWS_ENDPOINT_URL")),
		),
		Region: cmp.Or(
			strings.TrimSpace(getenv("AWS_REGION")),
			strings.TrimSpace(getenv("AWS_DEFAULT_REGION")),
			"ap-southeast-3",
		),
		KeyID:           keyID,
		AccessKeyID:     getenv("AWS_ACCESS_KEY_ID"),
		SecretAccessKey: getenv("AWS_SECRET_ACCESS_KEY"),
		SessionToken:    getenv("AWS_SESSION_TOKEN"),
	}
}

// KMSEscrowWrapper is the outer escrow layer backed by a dedicated AWS KMS customer master key: each item gets a
// random DEK, and the DEK is wrapped by KMS with the item scope as EncryptionContext.
type KMSEscrowWrapper struct {
	vault *AWSKMSVault
}

// NewKMSEscrowWrapper builds the escrow layer on an AWS KMS key.
//
// Purpose: Lets SNAP_ESCROW_KMS_KEY_ID replace the local SNAP_ESCROW_KEK; the escrow KEK then never exists outside KMS.
// Inputs: cfg (endpoint, region, credentials; KeyID is the escrow CMK and must differ from the runtime CMK).
// Outputs: *KMSEscrowWrapper, or an error for an empty key id or invalid endpoint.
func NewKMSEscrowWrapper(cfg AWSKMSConfig) (*KMSEscrowWrapper, error) {
	v, err := NewAWSKMSVault(cfg)
	if err != nil {
		return nil, err
	}
	return &KMSEscrowWrapper{vault: v}, nil
}

// NewKMSEscrowWrapperFromEnv builds the escrow layer from the same AWS_* environment as the runtime vault.
//
// Purpose: snapd-cli serve bootstrap for SNAP_ESCROW_KMS_KEY_ID.
// Inputs: getenv (environment lookup), keyID (escrow CMK id, ARN or alias).
// Outputs: *KMSEscrowWrapper, or an error.
func NewKMSEscrowWrapperFromEnv(getenv func(string) string, keyID string) (*KMSEscrowWrapper, error) {
	return NewKMSEscrowWrapper(awsKMSConfigFromEnv(getenv, keyID))
}

// KMSBundleSigner signs export bundle manifests with an AWS KMS Ed25519 key (ECC_NIST_EDWARDS25519), so the bundle
// signing key never exists outside KMS.
type KMSBundleSigner struct {
	vault *AWSKMSVault

	mu  sync.Mutex
	pub ed25519.PublicKey
}

// NewKMSBundleSigner builds a signer on an AWS KMS Ed25519 key.
//
// Purpose: SNAP_BUNDLE_SIGNING_KMS_KEY_ID replaces the local SNAP_BUNDLE_SIGNING_KEY.
// Inputs: cfg (endpoint, region, credentials; KeyID is the SIGN_VERIFY Ed25519 key).
// Outputs: *KMSBundleSigner, or an error for an empty key id or invalid endpoint.
func NewKMSBundleSigner(cfg AWSKMSConfig) (*KMSBundleSigner, error) {
	v, err := NewAWSKMSVault(cfg)
	if err != nil {
		return nil, err
	}
	return &KMSBundleSigner{vault: v}, nil
}

// NewKMSBundleSignerFromEnv builds the KMS bundle signer from the same AWS_* environment as the runtime vault.
//
// Purpose: snapd-cli serve bootstrap for SNAP_BUNDLE_SIGNING_KMS_KEY_ID.
// Inputs: getenv, keyID.
// Outputs: *KMSBundleSigner, or an error.
func NewKMSBundleSignerFromEnv(getenv func(string) string, keyID string) (*KMSBundleSigner, error) {
	return NewKMSBundleSigner(awsKMSConfigFromEnv(getenv, keyID))
}

// Sign signs msg with TrentService.Sign (ED25519_SHA_512, RAW: standard Ed25519 over the message).
//
// Purpose: escrow.Signer implementation.
// Inputs: ctx, msg (manifest bytes).
// Outputs: 64-byte signature, or a KMS error.
func (s *KMSBundleSigner) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	var resp struct {
		Signature string `json:"Signature"`
	}
	if err := s.vault.callTrent(ctx, "TrentService.Sign", map[string]any{
		"KeyId": s.vault.keyID, "Message": base64.StdEncoding.EncodeToString(msg),
		"MessageType": "RAW", "SigningAlgorithm": "ED25519_SHA_512",
	}, &resp); err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(resp.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("provider: aws kms returned an invalid Ed25519 signature")
	}
	return sig, nil
}

// Public returns the key's Ed25519 public key, fetched once with TrentService.GetPublicKey.
//
// Purpose: escrow.Signer implementation; status screens and the vault verify bundles with it.
// Inputs: ctx.
// Outputs: Ed25519 public key, or a KMS or parse error.
func (s *KMSBundleSigner) Public(ctx context.Context) (ed25519.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pub != nil {
		return s.pub, nil
	}
	var resp struct {
		PublicKey string `json:"PublicKey"`
	}
	if err := s.vault.callTrent(ctx, "TrentService.GetPublicKey", map[string]any{"KeyId": s.vault.keyID}, &resp); err != nil {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(resp.PublicKey)
	if err != nil {
		return nil, errors.New("provider: aws kms returned an invalid public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	pub, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("provider: bundle signing key is not an Ed25519 key")
	}
	s.pub = pub
	return pub, nil
}

// Wrap seals an inner escrow ciphertext under the escrow CMK.
//
// Purpose: escrow.Wrapper implementation.
// Inputs: ctx, aad (escrow.ItemAAD), inner (age ciphertext).
// Outputs: JSON envelope bound to the escrow CMK and aad, or a KMS error.
func (w *KMSEscrowWrapper) Wrap(ctx context.Context, aad, inner []byte) ([]byte, error) {
	return w.vault.sealBytesJSON(ctx, aad, inner)
}

// Unwrap opens an escrow envelope; KMS refuses a different key or scope.
//
// Purpose: escrow.Wrapper implementation used only by the export path.
// Inputs: ctx, aad, blob.
// Outputs: Inner age ciphertext, or ErrEnvelopeAuthentication.
func (w *KMSEscrowWrapper) Unwrap(ctx context.Context, aad, blob []byte) ([]byte, error) {
	return w.vault.openBytesJSON(ctx, aad, blob)
}

// CloneForKey returns a sibling AWSKMSVault bound to a different KMS KeyID while sharing the pooled HTTP transport.
//
// Purpose: Instantiates per-tenant isolated Production KMS vaults without duplicating TCP connection pools.
// Inputs: keyID (dedicated customer CMK KeyId, ARN, or alias).
// Outputs: *AWSKMSVault bound to keyID, or ErrInvalidMasterKey if keyID is empty.
func (v *AWSKMSVault) CloneForKey(keyID string) (*AWSKMSVault, error) {
	trimmed := strings.TrimSpace(keyID)
	if trimmed == "" {
		return nil, snapcrypto.ErrInvalidMasterKey
	}
	return &AWSKMSVault{
		endpointURL:     v.endpointURL,
		hostHeader:      v.hostHeader,
		canonicalPath:   v.canonicalPath,
		canonicalQuery:  v.canonicalQuery,
		region:          v.region,
		keyID:           trimmed,
		accessKeyID:     v.accessKeyID,
		secretAccessKey: v.secretAccessKey,
		sessionToken:    v.sessionToken,
		httpClient:      v.httpClient,
		entries:         make(map[string]storedEntry),
	}, nil
}

// KEKID returns the configured AWS KMS KeyId, ARN, or alias for this vault instance.
//
// Purpose: Exposes the active KMS Master Key identifier for envelope routing and health inspection.
// Inputs: None.
// Outputs: Configured KMS key identifier string.
func (v *AWSKMSVault) KEKID() string {
	return v.keyID
}

// CreateCustomerMasterKey provisions a new dedicated customer-managed symmetric KMS key (and optional alias) in AWS KMS / Floci.
//
// Purpose: Dynamically provisions an isolated KMS key per Production tenant during zero-downtime plan upgrades.
// Inputs: ctx (request context), aliasName (optional `alias/...` name), description (human-readable key ownership tag).
// Outputs: (KeyId, Key ARN, nil) on success, or error if KMS CreateKey/CreateAlias fails.
func (v *AWSKMSVault) CreateCustomerMasterKey(ctx context.Context, aliasName, description string) (string, string, error) {
	reqPayload := map[string]any{
		"Description": cmp.Or(strings.TrimSpace(description), "snapd dedicated tenant kms key"),
		"KeyUsage":    "ENCRYPT_DECRYPT",
		"KeySpec":     "SYMMETRIC_DEFAULT",
	}
	var resp struct {
		KeyMetadata AWSKMSKeyMetadata `json:"KeyMetadata"`
	}
	if err := v.callTrent(ctx, "TrentService.CreateKey", reqPayload, &resp); err != nil {
		return "", "", err
	}
	if resp.KeyMetadata.KeyID == "" {
		return "", "", fmt.Errorf("provider: aws kms CreateKey returned empty KeyId")
	}
	if trimmedAlias := strings.TrimSpace(aliasName); trimmedAlias != "" {
		if !strings.HasPrefix(trimmedAlias, "alias/") {
			trimmedAlias = "alias/" + trimmedAlias
		}
		aliasReq := map[string]string{
			"AliasName":   trimmedAlias,
			"TargetKeyId": resp.KeyMetadata.KeyID,
		}
		if err := v.callTrent(ctx, "TrentService.CreateAlias", aliasReq, nil); err != nil {
			return "", "", err
		}
	}
	return resp.KeyMetadata.KeyID, resp.KeyMetadata.ARN, nil
}

// DescribeKey queries AWS KMS / Floci metadata for a KeyId, ARN, or alias.
//
// Purpose: Verifies KMS key existence and enabled state during health checks and tenant isolation audits.
// Inputs: ctx (request context), keyID (target KeyId, ARN, or alias; defaults to v.keyID when empty).
// Outputs: AWSKMSKeyMetadata on success, or error if the key is missing or unreachable.
func (v *AWSKMSVault) DescribeKey(ctx context.Context, keyID string) (AWSKMSKeyMetadata, error) {
	var resp struct {
		KeyMetadata AWSKMSKeyMetadata `json:"KeyMetadata"`
	}
	err := v.callTrent(ctx, "TrentService.DescribeKey", map[string]string{
		"KeyId": cmp.Or(strings.TrimSpace(keyID), v.keyID),
	}, &resp)
	if err != nil {
		return AWSKMSKeyMetadata{}, err
	}
	return resp.KeyMetadata, nil
}

// Capabilities reports AWSKMSVault's RSA-2048+ and arbitrary-length (36B/64B) HMAC envelope capabilities.
//
// Purpose: Satisfies KeyAdminProvider capability discovery.
// Inputs: ctx (request context).
// Outputs: Capabilities struct and nil error (or context cancellation error).
func (v *AWSKMSVault) Capabilities(ctx context.Context) (Capabilities, error) {
	if err := ctx.Err(); err != nil {
		return Capabilities{}, err
	}
	return Capabilities{
		ProviderName:         ProviderAWSKMS,
		SupportsRSASign:      true,
		SupportsHMACEnvelope: true,
		MaxSecretBytes:       256,
	}, nil
}

// Health executes a live Encrypt + Decrypt probe against AWS KMS / Floci to verify reachability, credentials, and key state.
//
// Purpose: Implements fail-closed KMS readiness checks (`KMS SEALED`) with measured round-trip latency in milliseconds.
// Inputs: ctx (request context).
// Outputs: HealthStatus with Sealed=true and LatencyMs, or error if KMS round-trip fails.
func (v *AWSKMSVault) Health(ctx context.Context) (HealthStatus, error) {
	if err := ctx.Err(); err != nil {
		return HealthStatus{}, err
	}
	start := time.Now()
	probeAAD := []byte("snapd:awskms:healthz")
	wrapped, err := v.kmsEncryptDEK(ctx, probeAAD, bytes.Repeat([]byte{0x5a}, snapcrypto.AES256KeySize))
	if err != nil {
		return HealthStatus{}, err
	}
	unwrapped, err := v.kmsDecryptDEK(ctx, v.keyID, probeAAD, wrapped)
	if err != nil {
		return HealthStatus{}, err
	}
	clear(unwrapped)
	return HealthStatus{
		Provider:  ProviderAWSKMS,
		KeyID:     v.keyID,
		Sealed:    true,
		LatencyMs: time.Since(start).Milliseconds(),
	}, nil
}

// CreateRSA generates an RSA keypair, encrypts its PKCS#8 PEM with a random DEK, and wraps the DEK via AWS KMS / Floci.
//
// Purpose: Provides non-exportable RSA-2048+ key generation backed by AWS KMS / Floci customer master keys.
// Inputs: ctx (request context), req (CreateRSARequest with bit size and ScopeAAD).
// Outputs: CreatedRSAKey with KMS-wrapped EncryptedEnvelope, SPKI PublicKeyPEM, and SHA-256 fingerprint.
func (v *AWSKMSVault) CreateRSA(ctx context.Context, req CreateRSARequest) (CreatedRSAKey, error) {
	return createRSA(ctx, req, ProviderAWSKMS, func(raw []byte) ([]byte, error) { return v.sealBytesJSON(ctx, req.ScopeAAD, raw) }, func(id string, entry storedEntry) {
		v.mu.Lock()
		defer v.mu.Unlock()
		v.entries[id] = entry
	})

}

// ProvisionHMAC seals a raw 36-byte UUID or 64-byte shared secret using AES-256-GCM envelope encryption wrapped by AWS KMS.
//
// Purpose: Overcomes AWS KMS native HMAC_512's >=64B import limit while keeping raw 36B UUID secrets write-only and KMS-protected.
// Inputs: ctx (request context), req (ProvisionHMACRequest with raw SecretBytes and ScopeAAD).
// Outputs: ProvisionedHMACKey with KMS-wrapped EncryptedEnvelope bytes.
func (v *AWSKMSVault) ProvisionHMAC(ctx context.Context, req ProvisionHMACRequest) (ProvisionedHMACKey, error) {
	if err := ctx.Err(); err != nil {
		return ProvisionedHMACKey{}, err
	}
	envBytes, err := v.sealBytesJSON(ctx, req.ScopeAAD, req.SecretBytes)
	if err != nil {
		return ProvisionedHMACKey{}, err
	}
	ref := ProviderKeyRef{
		Provider: ProviderAWSKMS,
		KeyID:    req.KeyID,
		Version:  cmp.Or(req.Version, "1"),
	}
	v.mu.Lock()
	v.entries[ref.String()] = storedEntry{
		aad:      bytes.Clone(req.ScopeAAD),
		envelope: envBytes,
	}
	v.mu.Unlock()

	return ProvisionedHMACKey{
		Ref:               ref,
		EncryptedEnvelope: envBytes,
	}, nil
}

// SignRSA signs a 32-byte SHA-256 digest using an in-memory registered ProviderKeyRef.
//
// Purpose: Implements RuntimeProvider.SignRSA for registered key references.
// Inputs: ctx (request context), ref (ProviderKeyRef), digest ([32]byte SHA-256 digest).
// Outputs: Raw RSASSA-PKCS1-v1_5 signature bytes, or error if key is missing/disabled.
func (v *AWSKMSVault) SignRSA(ctx context.Context, ref ProviderKeyRef, digest [32]byte) ([]byte, error) {
	entry, err := v.lookupActiveEntry(ref)
	if err != nil {
		return nil, err
	}
	return v.SignRSAEnvelope(ctx, entry.aad, entry.envelope, digest)
}

// SignRSAEnvelope unwraps (through KMS, every call) an AWS KMS-sealed RSA private key envelope under aad and signs digest.
//
// Purpose: Stateless database-backed RSA B2B token signing; no DEK or private key outlives the call.
// Inputs: ctx (request context), aad (scope AAD), envelope (JSON EnvelopeRecord), digest ([32]byte SHA-256 digest).
// Outputs: Raw RSASSA-PKCS1-v1_5 signature bytes, or error if KMS/AAD authentication fails.
func (v *AWSKMSVault) SignRSAEnvelope(ctx context.Context, aad, envelope []byte, digest [32]byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var rec snapcrypto.EnvelopeRecord
	if err := json.Unmarshal(envelope, &rec); err != nil {
		return nil, fmt.Errorf("%w: invalid envelope json", snapcrypto.ErrEnvelopeAuthentication)
	}
	priv, err := v.openRSAPrivateKey(ctx, aad, rec)
	if err != nil {
		return nil, err
	}
	return snapcrypto.SignRSASHA256Digest(priv, digest)
}

// MAC computes a raw 64-byte HMAC-SHA512 tag over message using an in-memory registered ProviderKeyRef.
//
// Purpose: Implements RuntimeProvider.MAC without exposing secret material.
// Inputs: ctx (request context), ref (ProviderKeyRef), message (canonical StringToSign bytes).
// Outputs: 64-byte raw HMAC-SHA512 tag, or error.
func (v *AWSKMSVault) MAC(ctx context.Context, ref ProviderKeyRef, message []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entry, err := v.lookupActiveEntry(ref)
	if err != nil {
		return nil, err
	}
	secret, err := v.openBytesJSON(ctx, entry.aad, entry.envelope)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	return snapcrypto.SignHMACSHA512(secret, message)
}

// VerifyMAC verifies a raw 64-byte HMAC-SHA512 tag in constant time using an in-memory registered ProviderKeyRef.
//
// Purpose: Implements RuntimeProvider.VerifyMAC without exposing secret material.
// Inputs: ctx (request context), ref (ProviderKeyRef), message (canonical bytes), mac (expected MAC bytes).
// Outputs: (true, nil) if valid, (false, nil) on mismatch, or error.
func (v *AWSKMSVault) VerifyMAC(ctx context.Context, ref ProviderKeyRef, message, mac []byte) (bool, error) {
	expected, err := v.MAC(ctx, ref, message)
	if err != nil {
		return false, err
	}
	return hmac.Equal(expected, mac), nil
}

// SignHMACEnvelopeBase64 unwraps (through KMS, every call) an AWS KMS-sealed HMAC secret under aad and computes Base64 HMAC-SHA512.
//
// Purpose: High-throughput stateless HMAC-SHA512 signing supporting 36-byte UUID and 64-byte partner secrets identically.
// Inputs: ctx (request context), aad (scope AAD), envelope (JSON EnvelopeRecord), message (canonical StringToSign bytes).
// Outputs: Standard Base64 X-SIGNATURE string, or error on KMS/AAD failure.
func (v *AWSKMSVault) SignHMACEnvelopeBase64(ctx context.Context, aad, envelope, message []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	secret, err := v.openBytesJSON(ctx, aad, envelope)
	if err != nil {
		return "", err
	}
	defer clear(secret)
	return snapcrypto.SignHMACSHA512Base64(secret, message)
}

// VerifyHMACEnvelopeBase64 unwraps (through KMS, every call) an AWS KMS-sealed HMAC secret and verifies X-SIGNATURE in constant time.
//
// Purpose: Stateless inbound callback/webhook verification across ACTIVE and VERIFY_ONLY key versions.
// Inputs: ctx (request context), aad (scope AAD), envelope (JSON EnvelopeRecord), message (canonical bytes), signatureBase64.
// Outputs: (true, nil) if valid, (false, nil) on mismatch, or error on KMS/AAD/Base64 failure.
func (v *AWSKMSVault) VerifyHMACEnvelopeBase64(ctx context.Context, aad, envelope, message []byte, signatureBase64 string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	secret, err := v.openBytesJSON(ctx, aad, envelope)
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
func (v *AWSKMSVault) PublicKey(ctx context.Context, ref ProviderKeyRef) (*rsa.PublicKey, error) {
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

// Disable marks an in-memory registered ProviderKeyRef as disabled.
//
// Purpose: Immediately blocks runtime signing/MAC calls for a suspended reference.
// Inputs: ctx (request context), ref (ProviderKeyRef).
// Outputs: nil on success, or ErrKeyNotFound.
func (v *AWSKMSVault) Disable(ctx context.Context, ref ProviderKeyRef) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	v.mu.Lock()
	entry, ok := v.entries[ref.String()]
	if !ok {
		v.mu.Unlock()
		return ErrKeyNotFound
	}
	entry.disabled = true
	v.entries[ref.String()] = entry
	v.mu.Unlock()
	return nil
}

// ScheduleDestroy removes an in-memory registered ProviderKeyRef and zeroes its envelope bytes.
//
// Purpose: Permanently purges retired key references from memory.
// Inputs: ctx (request context), ref (ProviderKeyRef).
// Outputs: nil on success, or ErrKeyNotFound.
func (v *AWSKMSVault) ScheduleDestroy(ctx context.Context, ref ProviderKeyRef) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	v.mu.Lock()
	entry, ok := v.entries[ref.String()]
	if !ok {
		v.mu.Unlock()
		return ErrKeyNotFound
	}
	clear(entry.envelope)
	delete(v.entries, ref.String())
	v.mu.Unlock()
	return nil
}

// UnwrapEnvelopeDEK decrypts the 32-byte DEK of a Version 2 AWS KMS EnvelopeRecord under expected scope AAD.
//
// Purpose: Implements EnvelopeRewrapProvider.UnwrapEnvelopeDEK for zero-downtime Shared <-> Dedicated KMS key migrations.
// Inputs: ctx (request context), aad (scope AAD), rec (EnvelopeRecord).
// Outputs: 32-byte DEK (caller must clear), or ErrEnvelopeAuthentication if KMS Decrypt or key ownership fails.
func (v *AWSKMSVault) UnwrapEnvelopeDEK(ctx context.Context, aad []byte, rec snapcrypto.EnvelopeRecord) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rec.Version != snapcrypto.EnvelopeVersionAWSKMS || len(rec.WrappedDEK) == 0 {
		return nil, snapcrypto.ErrEnvelopeAuthentication
	}
	if !kmsKeyIDMatches(v.keyID, rec.KEKID) {
		return nil, snapcrypto.ErrEnvelopeAuthentication
	}

	return v.kmsDecryptDEK(ctx, v.keyID, aad, rec.WrappedDEK)
}

// WrapEnvelopeDEK encrypts an existing 32-byte DEK under this AWSKMSVault's CMK without altering payload ciphertext.
//
// Purpose: Implements EnvelopeRewrapProvider.WrapEnvelopeDEK for zero-downtime tenant KMS upgrades and downgrades.
// Inputs: ctx (request context), aad (scope AAD), dek (32-byte DEK), ciphertext (existing payload), payloadNonce (12B nonce).
// Outputs: JSON-encoded Version 2 EnvelopeRecord bound to v.keyID, or error.
func (v *AWSKMSVault) WrapEnvelopeDEK(ctx context.Context, aad, dek, ciphertext, payloadNonce []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(dek) != snapcrypto.AES256KeySize || len(ciphertext) == 0 || len(payloadNonce) == 0 {
		return nil, snapcrypto.ErrEnvelopeAuthentication
	}
	wrappedDEK, err := v.kmsEncryptDEK(ctx, aad, dek)
	if err != nil {
		return nil, err
	}
	rec := snapcrypto.EnvelopeRecord{
		Version:      snapcrypto.EnvelopeVersionAWSKMS,
		KEKID:        v.keyID,
		WrappedDEK:   wrappedDEK,
		Ciphertext:   bytes.Clone(ciphertext),
		PayloadNonce: bytes.Clone(payloadNonce),
	}
	return json.Marshal(rec)
}

// sealBytesJSON encrypts plaintext with a random 32-byte DEK and wraps the DEK via AWS KMS TrentService.Encrypt.
//
// Purpose: Internal envelope sealing pipeline used by CreateRSA and ProvisionHMAC.
// Inputs: ctx (request context), aad (scope AAD), plaintext (secret bytes).
// Outputs: JSON-marshaled Version 2 EnvelopeRecord bytes, or error.
func (v *AWSKMSVault) sealBytesJSON(ctx context.Context, aad, plaintext []byte) ([]byte, error) {
	dek, ciphertext, payloadNonce, err := snapcrypto.SealPayloadWithRandomDEK(aad, plaintext)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return v.WrapEnvelopeDEK(ctx, aad, dek, ciphertext, payloadNonce)
}

// openBytesJSON unmarshals a Version 2 EnvelopeRecord, unwraps its DEK through KMS, and opens the AES-256-GCM payload.
//
// Purpose: Internal envelope opening pipeline used by HMAC signing and verification methods.
// Inputs: ctx (request context), aad (expected scope AAD), rawJSON (JSON EnvelopeRecord bytes).
// Outputs: Plaintext secret bytes (caller must clear), or ErrEnvelopeAuthentication.
func (v *AWSKMSVault) openBytesJSON(ctx context.Context, aad, rawJSON []byte) ([]byte, error) {
	var rec snapcrypto.EnvelopeRecord
	if err := json.Unmarshal(rawJSON, &rec); err != nil {
		return nil, fmt.Errorf("%w: invalid envelope json", snapcrypto.ErrEnvelopeAuthentication)
	}
	dek, err := v.UnwrapEnvelopeDEK(ctx, aad, rec)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return snapcrypto.OpenPayloadWithDEK(dek, rec.PayloadNonce, aad, rec.Ciphertext)
}

// openRSAPrivateKey unwraps an RSA envelope through KMS and parses the private key for a single signature.
//
// Purpose: Keeps no key material between calls: the DEK and PKCS#8 bytes are cleared before returning, and the parsed
// key is only referenced by the caller for the duration of one signature.
// Inputs: ctx (request context), aad (expected scope AAD), rec (Version 2 EnvelopeRecord).
// Outputs: Validated *rsa.PrivateKey, or error if KMS/AAD/PEM validation fails.
func (v *AWSKMSVault) openRSAPrivateKey(ctx context.Context, aad []byte, rec snapcrypto.EnvelopeRecord) (*rsa.PrivateKey, error) {
	if rec.Version != snapcrypto.EnvelopeVersionAWSKMS || len(rec.WrappedDEK) == 0 || !kmsKeyIDMatches(v.keyID, rec.KEKID) {
		return nil, snapcrypto.ErrEnvelopeAuthentication
	}
	dek, err := v.UnwrapEnvelopeDEK(ctx, aad, rec)
	if err != nil {
		return nil, err
	}
	defer clear(dek)

	pkcs8PEM, err := snapcrypto.OpenPayloadWithDEK(dek, rec.PayloadNonce, aad, rec.Ciphertext)
	if err != nil {
		return nil, err
	}
	defer clear(pkcs8PEM)
	return snapcrypto.ParsePrivateKeyPEM(pkcs8PEM)
}

// kmsEncryptDEK invokes AWS KMS / Floci TrentService.Encrypt binding the 32-byte DEK to EncryptionContext["snapd_aad"].
//
// Purpose: Wraps a 32-byte AES-256 DEK inside AWS KMS / Floci hardware or customer-managed key boundaries.
// Inputs: ctx (request context), aad (scope AAD bytes), dek (32-byte DEK).
// Outputs: Raw KMS CiphertextBlob bytes, or error on KMS failure.
func (v *AWSKMSVault) kmsEncryptDEK(ctx context.Context, aad, dek []byte) ([]byte, error) {
	reqPayload := map[string]any{
		"KeyId":     v.keyID,
		"Plaintext": base64.StdEncoding.EncodeToString(dek),
		"EncryptionContext": map[string]string{
			"snapd_aad": hex.EncodeToString(aad),
		},
	}
	var resp struct {
		CiphertextBlob string `json:"CiphertextBlob"`
	}
	if err := v.callTrent(ctx, "TrentService.Encrypt", reqPayload, &resp); err != nil {
		return nil, err
	}
	blob, err := base64.StdEncoding.DecodeString(resp.CiphertextBlob)
	if err != nil || len(blob) == 0 {
		return nil, fmt.Errorf("provider: invalid aws kms CiphertextBlob")
	}
	return blob, nil
}

// kmsDecryptDEK invokes AWS KMS / Floci TrentService.Decrypt enforcing KeyId ownership and EncryptionContext["snapd_aad"].
//
// Purpose: Recovers a 32-byte DEK from AWS KMS / Floci only when both customer KeyId and scope AAD match.
// Inputs: ctx (request context), expectedKeyID (CMK ID/ARN/alias), aad (scope AAD bytes), ciphertextBlob (raw KMS blob).
// Outputs: 32-byte plaintext DEK (caller must clear), or ErrEnvelopeAuthentication on KMS rejection.
func (v *AWSKMSVault) kmsDecryptDEK(ctx context.Context, expectedKeyID string, aad, ciphertextBlob []byte) ([]byte, error) {
	reqPayload := map[string]any{
		"KeyId":          expectedKeyID,
		"CiphertextBlob": base64.StdEncoding.EncodeToString(ciphertextBlob),
		"EncryptionContext": map[string]string{
			"snapd_aad": hex.EncodeToString(aad),
		},
	}
	var resp struct {
		Plaintext string `json:"Plaintext"`
	}
	if err := v.callTrent(ctx, "TrentService.Decrypt", reqPayload, &resp); err != nil {
		return nil, fmt.Errorf("%w: %w", snapcrypto.ErrEnvelopeAuthentication, err)
	}
	dek, err := base64.StdEncoding.DecodeString(resp.Plaintext)
	if err != nil || len(dek) != snapcrypto.AES256KeySize {
		clear(dek)
		return nil, snapcrypto.ErrEnvelopeAuthentication
	}
	return dek, nil
}

// callTrent executes an AWS SigV4-signed JSON-RPC 1.1 POST request against AWS KMS or Floci.
//
// Purpose: Pure Go standard-library AWS KMS wire client with zero external SDK dependencies.
// Inputs: ctx (request context), target (e.g. "TrentService.Encrypt"), payload (JSON-serializable request), out (optional response pointer).
// Outputs: nil on HTTP 2xx (unmarshaling body into out when non-nil), or descriptive error on network/HTTP failure.
func (v *AWSKMSVault) callTrent(ctx context.Context, target string, payload any, out any) error {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("provider: marshal kms request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpointURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("provider: build kms request: %w", err)
	}
	nowUTC := time.Now().UTC()
	v.signAWSRequestV4(req, target, bodyBytes, nowUTC)

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("provider: kms %s transport error: %w", target, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("provider: read kms %s response: %w", target, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("provider: kms %s failed with status %d: %s", target, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if out != nil && len(bytes.TrimSpace(respBody)) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("provider: decode kms %s response: %w", target, err)
		}
	}
	return nil
}

// signAWSRequestV4 attaches AWS Signature Version 4 (`AWS4-HMAC-SHA256`) headers for service `kms`.
//
// Purpose: Authenticates JSON-RPC 1.1 requests with both real AWS KMS endpoints and local Floci KMS emulators.
// Inputs: req (*http.Request), target (X-Amz-Target action), body (request payload bytes), nowUTC (UTC signing timestamp).
// Outputs: Mutates req.Header in place with Content-Type, X-Amz-Date, X-Amz-Target, optional X-Amz-Security-Token, and Authorization.
func (v *AWSKMSVault) signAWSRequestV4(req *http.Request, target string, body []byte, nowUTC time.Time) {
	const contentType = "application/x-amz-json-1.1"
	amzDate := nowUTC.Format("20060102T150405Z")
	dateStamp := nowUTC.Format("20060102")
	payloadHash := sha256HexBytes(body)

	req.Host = v.hostHeader
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Target", target)

	signedHeaders := "content-type;host;x-amz-date;x-amz-target"
	canonicalHeaders := fmt.Sprintf(
		"content-type:%s\nhost:%s\nx-amz-date:%s\nx-amz-target:%s\n",
		contentType, v.hostHeader, amzDate, target,
	)
	if v.sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", v.sessionToken)
		signedHeaders = "content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
		canonicalHeaders = fmt.Sprintf(
			"content-type:%s\nhost:%s\nx-amz-date:%s\nx-amz-security-token:%s\nx-amz-target:%s\n",
			contentType, v.hostHeader, amzDate, v.sessionToken, target,
		)
	}

	canonicalRequest := strings.Join([]string{
		http.MethodPost,
		v.canonicalPath,
		v.canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/kms/aws4_request", dateStamp, v.region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256HexBytes([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256Bytes([]byte("AWS4"+v.secretAccessKey), []byte(dateStamp))
	kRegion := hmacSHA256Bytes(kDate, []byte(v.region))
	kService := hmacSHA256Bytes(kRegion, []byte("kms"))
	kSigning := hmacSHA256Bytes(kService, []byte("aws4_request"))
	signature := hex.EncodeToString(hmacSHA256Bytes(kSigning, []byte(stringToSign)))

	req.Header.Set(
		"Authorization",
		fmt.Sprintf(
			"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
			v.accessKeyID, credentialScope, signedHeaders, signature,
		),
	)
}

// lookupActiveEntry retrieves a non-disabled storedEntry from the in-memory reference map.
//
// Purpose: Enforces fail-closed checks on missing, disabled, or destroyed ProviderKeyRef handles.
// Inputs: ref (ProviderKeyRef).
// Outputs: storedEntry, or ErrKeyNotFound / ErrKeyDisabled.
func (v *AWSKMSVault) lookupActiveEntry(ref ProviderKeyRef) (storedEntry, error) {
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

// kmsKeyIDMatches checks whether a vault's configured KeyId/ARN matches the EnvelopeRecord's recorded KEKID.
//
// Purpose: Permits exact KeyId or full AWS KMS ARN matching (`...:key/<uuid>`) while blocking cross-CMK envelope opening.
// Inputs: configuredID (vault KeyId/ARN/alias), envelopeKEKID (EnvelopeRecord.KEKID).
// Outputs: true if identifiers refer to the same KMS key, false otherwise.
func kmsKeyIDMatches(configuredID, envelopeKEKID string) bool {
	a := strings.TrimSpace(configuredID)
	b := strings.TrimSpace(envelopeKEKID)
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if _, afterA, ok := strings.Cut(a, ":key/"); ok {
		a = afterA
	}
	if _, afterB, ok := strings.Cut(b, ":key/"); ok {
		b = afterB
	}
	return a == b
}

// hmacSHA256Bytes computes raw HMAC-SHA256 over data using key for AWS SigV4 key derivation.
//
// Purpose: Internal SigV4 signing helper.
// Inputs: key (HMAC key bytes), data (message bytes).
// Outputs: 32-byte HMAC-SHA256 digest slice.
func hmacSHA256Bytes(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

// sha256HexBytes computes the lowercase hexadecimal SHA-256 digest of data.
//
// Purpose: Internal SigV4 payload and canonical request hashing helper.
// Inputs: data (input byte slice).
// Outputs: 64-character lowercase hex SHA-256 string.
func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
