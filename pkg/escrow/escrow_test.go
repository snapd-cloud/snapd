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
// Purpose: Both-or-neither escrow configuration, key decoding, zero recipients and malformed ciphertext.
// Inputs: t (*testing.T).
// Outputs: None.
func TestFromEnvAndEdgeCases(t *testing.T) {
	if w, s, err := escrow.FromEnv("", ""); w != nil || s != nil || err != nil {
		t.Fatal("empty config should disable escrow")
	}
	hexKey := strings.Repeat("ab", 32)
	b64Key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for _, bad := range [][2]string{{hexKey, ""}, {"", hexKey}, {"zz", hexKey}, {hexKey, "short"}} {
		if _, _, err := escrow.FromEnv(bad[0], bad[1]); err == nil {
			t.Errorf("FromEnv(%q, %q) accepted", bad[0], bad[1])
		}
	}
	w, signer, err := escrow.FromEnv(" "+hexKey+" ", b64Key)
	if err != nil || w == nil || len(signer) != 64 {
		t.Fatalf("FromEnv: %v", err)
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
