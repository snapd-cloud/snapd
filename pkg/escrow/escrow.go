// Package escrow seals SNAP credential secrets to a workspace Recovery Key and packages them as signed bundles.
//
// Two layers protect every escrowed secret. The inner layer is age (X25519) encryption to the Recovery Key
// recipient, applied the moment the secret enters snapd (seal-on-write); only the holders of the Recovery Key can
// remove it. The outer layer is an AES-256-GCM envelope under a separate escrow KEK, bound to the item's scope, so a
// database dump alone is useless and only the export path that holds the escrow KEK can read the inner ciphertext.
package escrow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
)

var (
	// ErrInvalidRecipient reports a Recovery Key recipient that is not a native age X25519 public key.
	ErrInvalidRecipient = errors.New("escrow: recovery key must be an age X25519 recipient (age1...)")
	// ErrWrongRecoveryKey reports ciphertext that the supplied Recovery Key cannot open.
	ErrWrongRecoveryKey = errors.New("escrow: item was not sealed to this recovery key")
	// ErrNotConfigured reports an escrow operation on a deployment without an escrow KEK or tenant recipient.
	ErrNotConfigured = errors.New("escrow: no recovery key configured")
)

// Recipient is a validated age X25519 Recovery Key public key.
type Recipient struct {
	s string
}

// ParseRecipient validates an age X25519 recipient string.
//
// Purpose: Boundary parser for Recovery Key public keys; passphrase, SSH and plugin recipients are rejected so every
// escrowed item opens with the same X25519 identity in the CLI and in the browser vault.
// Inputs: raw (recipient text, surrounding whitespace ignored).
// Outputs: Recipient, or ErrInvalidRecipient.
func ParseRecipient(raw string) (Recipient, error) {
	s := strings.TrimSpace(raw)
	if _, err := age.ParseX25519Recipient(s); err != nil {
		return Recipient{}, fmt.Errorf("%w: %w", ErrInvalidRecipient, err)
	}
	return Recipient{s: s}, nil
}

// String returns the canonical age1... encoding.
//
// Purpose: Stores and displays the recipient.
// Inputs: None.
// Outputs: Recipient string ("" for the zero value).
func (r Recipient) String() string { return r.s }

// IsZero reports whether no recipient is set.
//
// Purpose: Lets callers treat escrow as disabled for a tenant without a Recovery Key.
// Inputs: None.
// Outputs: true for the zero value.
func (r Recipient) IsZero() bool { return r.s == "" }

// Fingerprint returns the lowercase hex SHA-256 of the recipient string.
//
// Purpose: Short, comparable identity shown in the dashboard and written into bundle manifests.
// Inputs: None.
// Outputs: 64 hex characters.
func (r Recipient) Fingerprint() string {
	sum := sha256.Sum256([]byte(r.s))
	return hex.EncodeToString(sum[:])
}

// Seal encrypts plaintext to the Recovery Key (inner layer).
//
// Purpose: Seal-on-write for RSA private keys and HMAC secrets; bytes are sealed verbatim, never padded or hashed.
// Inputs: r (Recovery Key recipient), plaintext.
// Outputs: Binary age ciphertext, or ErrNotConfigured for a zero recipient.
func Seal(r Recipient, plaintext []byte) ([]byte, error) {
	if r.IsZero() {
		return nil, ErrNotConfigured
	}
	rcpt, err := age.ParseX25519Recipient(r.s)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRecipient, err)
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, rcpt)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// OpenItem decrypts one inner-layer ciphertext with the Recovery Key identity.
//
// Purpose: Used by snapd-cli escrow open; snapd servers never hold the identity.
// Inputs: id (Recovery Key identity), ciphertext (age binary).
// Outputs: Plaintext, ErrWrongRecoveryKey, or a parse error.
func OpenItem(id age.Identity, ciphertext []byte) ([]byte, error) {
	r, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if _, ok := errors.AsType[*age.NoIdentityMatchError](err); ok {
		return nil, ErrWrongRecoveryKey
	}
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// Wrapper is the outer escrow layer: an authenticated envelope under an escrow KEK kept apart from the runtime KEK.
type Wrapper interface {
	Wrap(ctx context.Context, aad, inner []byte) ([]byte, error)
	Unwrap(ctx context.Context, aad, blob []byte) ([]byte, error)
}

// LocalWrapper implements Wrapper with an AES-256-GCM envelope and a 32-byte escrow KEK from the environment.
type LocalWrapper struct {
	sealer *snapcrypto.EnvelopeSealer
}

// NewLocalWrapper builds the outer layer from a raw 32-byte escrow KEK.
//
// Purpose: Bootstraps SNAP_ESCROW_KEK for self-hosted deployments.
// Inputs: kekID (stable label stored in each envelope), key (32 bytes).
// Outputs: *LocalWrapper, or an error for a key of the wrong size.
func NewLocalWrapper(kekID string, key []byte) (*LocalWrapper, error) {
	s, err := snapcrypto.NewEnvelopeSealer(kekID, key)
	if err != nil {
		return nil, err
	}
	return &LocalWrapper{sealer: s}, nil
}

// Wrap seals the inner ciphertext under the escrow KEK and the item scope.
//
// Purpose: Outer layer applied before an escrow item is stored.
// Inputs: ctx, aad (ItemAAD), inner (age ciphertext).
// Outputs: JSON envelope bytes.
func (w *LocalWrapper) Wrap(ctx context.Context, aad, inner []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return w.sealer.SealJSON(aad, inner)
}

// Unwrap opens an outer envelope back to the inner age ciphertext.
//
// Purpose: Export path only; the result is still encrypted to the Recovery Key.
// Inputs: ctx, aad (must equal the AAD used at Wrap), blob.
// Outputs: Inner ciphertext, or an authentication error.
func (w *LocalWrapper) Unwrap(ctx context.Context, aad, blob []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return w.sealer.OpenJSON(aad, blob)
}

// ItemAAD binds an outer envelope to one key version of one credential environment.
//
// Purpose: Stops an escrow row from being replayed under another tenant, credential, environment, role or key version.
// Inputs: tenantID, credential (immutable name), environment, keyRole, keyVersionID (key_versions id).
// Outputs: Canonical AAD bytes.
func ItemAAD(tenantID, credential, environment, keyRole, keyVersionID string) []byte {
	return fmt.Appendf(nil, "snapd:escrow:v1|tenant=%s|cred=%s|env=%s|role=%s|kv=%s", tenantID, credential, environment, keyRole, keyVersionID)
}

// Signer signs bundle manifests with Ed25519, locally or inside a KMS.
type Signer interface {
	Sign(ctx context.Context, msg []byte) ([]byte, error)
	Public(ctx context.Context) (ed25519.PublicKey, error)
}

// LocalSigner is a Signer holding an Ed25519 key in memory (SNAP_BUNDLE_SIGNING_KEY).
type LocalSigner struct {
	key ed25519.PrivateKey
}

// NewLocalSigner wraps an Ed25519 private key.
//
// Purpose: Signer for self-hosted deployments and tests.
// Inputs: key (64-byte Ed25519 private key).
// Outputs: *LocalSigner.
func NewLocalSigner(key ed25519.PrivateKey) *LocalSigner { return &LocalSigner{key: key} }

// Sign signs msg.
//
// Purpose: Signer implementation.
// Inputs: ctx, msg.
// Outputs: 64-byte signature, or a context error.
func (s *LocalSigner) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ed25519.Sign(s.key, msg), nil
}

// Public returns the verification key.
//
// Purpose: Signer implementation.
// Inputs: ctx (unused).
// Outputs: Ed25519 public key.
func (s *LocalSigner) Public(context.Context) (ed25519.PublicKey, error) {
	return s.key.Public().(ed25519.PublicKey), nil
}

// KMS builds escrow keys that live in a KMS. Either field may be nil when that KMS feature is unavailable.
type KMS struct {
	Wrapper func(keyID string) (Wrapper, error)
	Signer  func(keyID string) (Signer, error)
}

// EnvConfig is the escrow part of the deployment environment.
type EnvConfig struct {
	// KEK is SNAP_ESCROW_KEK: a local 32-byte escrow key (hex or base64).
	KEK string
	// KMSKeyID is SNAP_ESCROW_KMS_KEY_ID: a dedicated KMS key that wraps escrow items instead of KEK.
	KMSKeyID string
	// SigningKey is SNAP_BUNDLE_SIGNING_KEY: a 32-byte Ed25519 seed (hex or base64).
	SigningKey string
	// SigningKMSKeyID is SNAP_BUNDLE_SIGNING_KMS_KEY_ID: a KMS Ed25519 key that signs manifests instead of SigningKey.
	SigningKMSKeyID string
	// RuntimeKMSKeyID is SNAP_KMS_KEY_ID; escrow KMS keys must be different keys.
	RuntimeKMSKeyID string
}

// FromEnv builds the escrow layer and bundle signer from the deployment environment.
//
// Purpose: Boundary parser for immutable configuration. Escrow is on when exactly one escrow key source (local KEK or
// KMS key) and exactly one signing source (local seed or KMS key) are set, and off when none of the four is. KMS
// escrow keys equal to the runtime key are refused, so the key that serves traffic never also protects escrow.
// Inputs: c (raw values), kms (KMS constructors; may be nil).
// Outputs: (nil, nil, nil) when escrow is off; the wrapper and signer when valid; an error otherwise.
func FromEnv(c EnvConfig, kms *KMS) (Wrapper, Signer, error) {
	kekRaw, kmsKey := strings.TrimSpace(c.KEK), strings.TrimSpace(c.KMSKeyID)
	signRaw, signKMS := strings.TrimSpace(c.SigningKey), strings.TrimSpace(c.SigningKMSKeyID)
	runtime := strings.TrimSpace(c.RuntimeKMSKeyID)
	switch {
	case kekRaw == "" && kmsKey == "" && signRaw == "" && signKMS == "":
		return nil, nil, nil
	case kekRaw != "" && kmsKey != "":
		return nil, nil, errors.New("escrow: set SNAP_ESCROW_KEK or SNAP_ESCROW_KMS_KEY_ID, not both")
	case signRaw != "" && signKMS != "":
		return nil, nil, errors.New("escrow: set SNAP_BUNDLE_SIGNING_KEY or SNAP_BUNDLE_SIGNING_KMS_KEY_ID, not both")
	case (signRaw == "" && signKMS == "") || (kekRaw == "" && kmsKey == ""):
		return nil, nil, errors.New("escrow: set an escrow key (SNAP_ESCROW_KEK or SNAP_ESCROW_KMS_KEY_ID) and a signing key (SNAP_BUNDLE_SIGNING_KEY or SNAP_BUNDLE_SIGNING_KMS_KEY_ID), or none of them")
	case runtime != "" && (kmsKey == runtime || signKMS == runtime):
		return nil, nil, errors.New("escrow: SNAP_ESCROW_KMS_KEY_ID and SNAP_BUNDLE_SIGNING_KMS_KEY_ID must be different KMS keys from SNAP_KMS_KEY_ID")
	case kmsKey != "" && (kms == nil || kms.Wrapper == nil), signKMS != "" && (kms == nil || kms.Signer == nil):
		return nil, nil, errors.New("escrow: a KMS escrow or signing key needs AWS KMS access")
	}
	var signer Signer
	if signKMS != "" {
		s, err := kms.Signer(signKMS)
		if err != nil {
			return nil, nil, fmt.Errorf("escrow: SNAP_BUNDLE_SIGNING_KMS_KEY_ID: %w", err)
		}
		signer = s
	} else {
		seed, err := decode32(signRaw)
		if err != nil {
			return nil, nil, fmt.Errorf("escrow: SNAP_BUNDLE_SIGNING_KEY: %w", err)
		}
		signer = NewLocalSigner(ed25519.NewKeyFromSeed(seed))
		clear(seed)
	}
	if kmsKey != "" {
		w, err := kms.Wrapper(kmsKey)
		if err != nil {
			return nil, nil, fmt.Errorf("escrow: SNAP_ESCROW_KMS_KEY_ID: %w", err)
		}
		return w, signer, nil
	}
	kek, err := decode32(kekRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("escrow: SNAP_ESCROW_KEK: %w", err)
	}
	defer clear(kek)
	w, err := NewLocalWrapper("escrow-kek-v1", kek)
	if err != nil {
		return nil, nil, err
	}
	return w, signer, nil
}

// Probe checks at startup that the escrow layer can wrap and unwrap and that the signer produces signatures its own
// public key verifies.
//
// Purpose: A wrong or unreachable escrow or signing key must stop the daemon, not surface later.
// Inputs: ctx, w, s.
// Outputs: nil, or the first failure.
func Probe(ctx context.Context, w Wrapper, s Signer) error {
	aad := []byte("snapd:escrow:v1|probe")
	blob, err := w.Wrap(ctx, aad, []byte("probe"))
	if err != nil {
		return fmt.Errorf("escrow: probe wrap: %w", err)
	}
	got, err := w.Unwrap(ctx, aad, blob)
	if err != nil || string(got) != "probe" {
		return fmt.Errorf("escrow: probe unwrap: %w", cmpErr(err))
	}
	sig, err := s.Sign(ctx, aad)
	if err != nil {
		return fmt.Errorf("escrow: probe sign: %w", err)
	}
	pub, err := s.Public(ctx)
	if err != nil {
		return fmt.Errorf("escrow: probe public key: %w", err)
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, aad, sig) {
		return errors.New("escrow: probe signature does not verify")
	}
	return nil
}

// cmpErr returns err, or a mismatch error when the round trip returned different bytes.
//
// Purpose: Probe reports something meaningful in both failure cases.
// Inputs: err.
// Outputs: Non-nil error.
func cmpErr(err error) error {
	if err != nil {
		return err
	}
	return errors.New("round trip returned different bytes")
}

// decode32 decodes a 32-byte key given as 64 hex characters or standard base64.
//
// Purpose: Shared key decoding for escrow configuration.
// Inputs: raw (trimmed text).
// Outputs: 32 bytes, or an error.
func decode32(raw string) ([]byte, error) {
	if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("want 32 bytes as 64 hex characters or base64")
}
