package escrow_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/snapd-cloud/snapd/pkg/escrow"
)

// newIdentity creates a fresh age X25519 Recovery Key for one test.
//
// Purpose: Gives each test an isolated Recovery Key pair.
// Inputs: t (*testing.T).
// Outputs: The identity and its parsed recipient.
func newIdentity(t *testing.T) (*age.X25519Identity, escrow.Recipient) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	rcpt, err := escrow.ParseRecipient(id.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	return id, rcpt
}

// TestParseRecipientAcceptsOnlyX25519 checks that only native age X25519 recipients become Recovery Keys.
//
// Purpose: Rejects passphrase, SSH and malformed recipients at the boundary.
// Inputs: t (*testing.T).
// Outputs: None (fails on an accepted invalid recipient or a rejected valid one).
func TestParseRecipientAcceptsOnlyX25519(t *testing.T) {
	_, rcpt := newIdentity(t)
	if !strings.HasPrefix(rcpt.String(), "age1") {
		t.Fatalf("recipient = %q", rcpt.String())
	}
	if len(rcpt.Fingerprint()) != 64 {
		t.Fatalf("fingerprint = %q, want 64 hex chars", rcpt.Fingerprint())
	}
	for _, bad := range []string{"", "age1", "ssh-ed25519 AAAA", "AGE-SECRET-KEY-1QQQ", "age1qqqq"} {
		if _, err := escrow.ParseRecipient(bad); !errors.Is(err, escrow.ErrInvalidRecipient) {
			t.Errorf("ParseRecipient(%q) err = %v, want ErrInvalidRecipient", bad, err)
		}
	}
	again, err := escrow.ParseRecipient("  " + rcpt.String() + "\n")
	if err != nil || again != rcpt {
		t.Fatalf("whitespace-trimmed parse = %v, %v", again, err)
	}
}

// TestSealRoundTripsExactBytes checks that sealed secrets open to byte-identical plaintext.
//
// Purpose: Proves a 36-byte UUID secret is never padded, hashed or re-encoded by escrow.
// Inputs: t (*testing.T).
// Outputs: None (fails if plaintext changes or a wrong identity opens it).
func TestSealRoundTripsExactBytes(t *testing.T) {
	id, rcpt := newIdentity(t)
	secret := []byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9")
	ct, err := escrow.Seal(rcpt, secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, secret) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := escrow.OpenItem(id, ct)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("OpenItem = %q, %v", got, err)
	}
	other, _ := newIdentity(t)
	if _, err := escrow.OpenItem(other, ct); !errors.Is(err, escrow.ErrWrongRecoveryKey) {
		t.Fatalf("wrong identity err = %v", err)
	}
}

// TestLocalWrapperBindsScope checks the outer escrow-KEK layer.
//
// Purpose: Proves the outer layer only opens under the exact scope AAD and the same escrow KEK.
// Inputs: t (*testing.T).
// Outputs: None (fails if a different scope or key opens the blob).
func TestLocalWrapperBindsScope(t *testing.T) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatal(err)
	}
	w, err := escrow.NewLocalWrapper("escrow-kek-v1", key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	aad := escrow.ItemAAD("t1", "nobu-payflow", "production", "outbound_hmac", "kv-1")
	blob, err := w.Wrap(ctx, aad, []byte("inner-age-ciphertext"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := w.Unwrap(ctx, aad, blob)
	if err != nil || string(got) != "inner-age-ciphertext" {
		t.Fatalf("Unwrap = %q, %v", got, err)
	}
	if _, err := w.Unwrap(ctx, escrow.ItemAAD("t1", "nobu-payflow", "sandbox", "outbound_hmac", "kv-1"), blob); err == nil {
		t.Fatal("unwrap under another environment succeeded")
	}
	otherKey := bytes.Repeat([]byte{7}, 32)
	other, _ := escrow.NewLocalWrapper("escrow-kek-v1", otherKey)
	if _, err := other.Unwrap(ctx, aad, blob); err == nil {
		t.Fatal("unwrap under another KEK succeeded")
	}
	if _, err := escrow.NewLocalWrapper("x", []byte("short")); err == nil {
		t.Fatal("short KEK accepted")
	}
}

// TestFromEnvAndEdgeCases covers configuration parsing and defensive branches.
//
// Purpose: Escrow key source rules (local KEK or KMS key, never both, never the runtime key), key decoding, the
// startup probe, zero recipients and malformed ciphertext.
// Inputs: t (*testing.T).
// Outputs: None.
func TestFromEnvAndEdgeCases(t *testing.T) {
	hexKey := strings.Repeat("ab", 32)
	b64Key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	local, _ := escrow.NewLocalWrapper("kms-stand-in", bytes.Repeat([]byte{9}, 32))
	var asked string
	kms := func(id string) (escrow.Wrapper, error) {
		asked = id
		if id == "broken" {
			return nil, errors.New("no such key")
		}
		return local, nil
	}
	if w, s, err := escrow.FromEnv(escrow.EnvConfig{}, kms); w != nil || s != nil || err != nil {
		t.Fatal("empty config should disable escrow")
	}
	for name, c := range map[string]escrow.EnvConfig{
		"kek without signer":        {KEK: hexKey},
		"kms without signer":        {KMSKeyID: "alias/escrow"},
		"signer without key":        {SigningKey: hexKey},
		"both key sources":          {KEK: hexKey, KMSKeyID: "alias/escrow", SigningKey: hexKey},
		"bad kek":                   {KEK: "zz", SigningKey: hexKey},
		"bad signer":                {KEK: hexKey, SigningKey: "short"},
		"kms equals runtime key":    {KMSKeyID: "alias/snapd", RuntimeKMSKeyID: " alias/snapd ", SigningKey: hexKey},
		"kms key the factory fails": {KMSKeyID: "broken", SigningKey: hexKey},
	} {
		if _, _, err := escrow.FromEnv(c, kms); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := escrow.FromEnv(escrow.EnvConfig{KMSKeyID: "alias/escrow", SigningKey: hexKey}, nil); err == nil {
		t.Error("KMS key accepted without KMS access")
	}
	w, signer, err := escrow.FromEnv(escrow.EnvConfig{KEK: " " + hexKey + " ", SigningKey: b64Key}, kms)
	if err != nil || w == nil || len(signer) != 64 {
		t.Fatalf("local FromEnv: %v", err)
	}
	kw, _, err := escrow.FromEnv(escrow.EnvConfig{KMSKeyID: "alias/escrow", RuntimeKMSKeyID: "alias/snapd", SigningKey: hexKey}, kms)
	if err != nil || kw != escrow.Wrapper(local) || asked != "alias/escrow" {
		t.Fatalf("kms FromEnv: %v asked=%q", err, asked)
	}
	if err := escrow.Probe(t.Context(), w); err != nil {
		t.Fatalf("probe: %v", err)
	}
	if err := escrow.Probe(t.Context(), failingWrapper{wrapErr: true}); err == nil {
		t.Fatal("probe ignored a wrap failure")
	}
	if err := escrow.Probe(t.Context(), failingWrapper{}); err == nil {
		t.Fatal("probe ignored an unwrap failure")
	}
	if err := escrow.Probe(t.Context(), failingWrapper{garble: true}); err == nil {
		t.Fatal("probe ignored a changed round trip")
	}
	if _, err := escrow.Seal(escrow.Recipient{}, []byte("x")); !errors.Is(err, escrow.ErrNotConfigured) {
		t.Fatalf("zero recipient: %v", err)
	}
	id, _ := newIdentity(t)
	if _, err := escrow.OpenItem(id, []byte("not age")); err == nil || errors.Is(err, escrow.ErrWrongRecoveryKey) {
		t.Fatalf("garbage ciphertext: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := w.Wrap(ctx, nil, nil); err == nil {
		t.Fatal("wrap ignored canceled context")
	}
	if _, err := w.Unwrap(ctx, nil, nil); err == nil {
		t.Fatal("unwrap ignored canceled context")
	}
}

// failingWrapper is a Wrapper that fails in a chosen way.
type failingWrapper struct{ wrapErr, garble bool }

// Wrap fails when wrapErr is set.
//
// Purpose: Probe failure paths.
// Inputs: ctx, aad, inner.
// Outputs: inner, or an error.
func (f failingWrapper) Wrap(_ context.Context, _, inner []byte) ([]byte, error) {
	if f.wrapErr {
		return nil, errors.New("kms down")
	}
	return inner, nil
}

// Unwrap returns other bytes when garble is set, and fails otherwise.
//
// Purpose: Probe failure paths.
// Inputs: ctx, aad, blob.
// Outputs: Bytes or an error.
func (f failingWrapper) Unwrap(_ context.Context, _, blob []byte) ([]byte, error) {
	if f.garble {
		return []byte("other"), nil
	}
	return nil, errors.New("access denied")
}
