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

// FromEnv builds the escrow layer and bundle signer from SNAP_ESCROW_KEK and SNAP_BUNDLE_SIGNING_KEY.
//
// Purpose: Boundary parser for immutable deployment configuration. Escrow is enabled only when both are set.
// Inputs: kekRaw (32-byte key, 64-char hex or base64), signingRaw (32-byte Ed25519 seed, hex or base64).
// Outputs: (nil, nil, nil) when both are empty; the wrapper and signer when both are valid; an error otherwise.
func FromEnv(kekRaw, signingRaw string) (Wrapper, ed25519.PrivateKey, error) {
	kekRaw, signingRaw = strings.TrimSpace(kekRaw), strings.TrimSpace(signingRaw)
	if kekRaw == "" && signingRaw == "" {
		return nil, nil, nil
	}
	if kekRaw == "" || signingRaw == "" {
		return nil, nil, errors.New("escrow: set both SNAP_ESCROW_KEK and SNAP_BUNDLE_SIGNING_KEY, or neither")
	}
	kek, err := decode32(kekRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("escrow: SNAP_ESCROW_KEK: %w", err)
	}
	defer clear(kek)
	seed, err := decode32(signingRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("escrow: SNAP_BUNDLE_SIGNING_KEY: %w", err)
	}
	defer clear(seed)
	w, err := NewLocalWrapper("escrow-kek-v1", kek)
	if err != nil {
		return nil, nil, err
	}
	return w, ed25519.NewKeyFromSeed(seed), nil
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
