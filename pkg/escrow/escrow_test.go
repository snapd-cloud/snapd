package escrow_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
// Purpose: Exactly one escrow key source and one signing source, never a KMS key equal to the runtime key, key
// decoding, the startup probe (wrap, unwrap, sign, verify), zero recipients and malformed ciphertext.
// Inputs: t (*testing.T).
// Outputs: None.
func TestFromEnvAndEdgeCases(t *testing.T) {
	hexKey := strings.Repeat("ab", 32)
	b64Key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	local, _ := escrow.NewLocalWrapper("kms-stand-in", bytes.Repeat([]byte{9}, 32))
	_, kmsPriv, _ := ed25519.GenerateKey(nil)
	kmsSigner := escrow.NewLocalSigner(kmsPriv)
	var asked []string
	kms := &escrow.KMS{
		Wrapper: func(id string) (escrow.Wrapper, error) {
			asked = append(asked, "wrap:"+id)
			if id == "broken" {
				return nil, errors.New("no such key")
			}
			return local, nil
		},
		Signer: func(id string) (escrow.Signer, error) {
			asked = append(asked, "sign:"+id)
			if id == "broken" {
				return nil, errors.New("no such key")
			}
			return kmsSigner, nil
		},
	}
	if w, s, err := escrow.FromEnv(escrow.EnvConfig{}, kms); w != nil || s != nil || err != nil {
		t.Fatal("empty config should disable escrow")
	}
	for name, c := range map[string]escrow.EnvConfig{
		"kek without signer":         {KEK: hexKey},
		"kms without signer":         {KMSKeyID: "alias/escrow"},
		"signer without key":         {SigningKey: hexKey},
		"kms signer without key":     {SigningKMSKeyID: "alias/sign"},
		"both key sources":           {KEK: hexKey, KMSKeyID: "alias/escrow", SigningKey: hexKey},
		"both signing sources":       {KEK: hexKey, SigningKey: hexKey, SigningKMSKeyID: "alias/sign"},
		"bad kek":                    {KEK: "zz", SigningKey: hexKey},
		"bad signer":                 {KEK: hexKey, SigningKey: "short"},
		"escrow kms equals runtime":  {KMSKeyID: "alias/snapd", RuntimeKMSKeyID: " alias/snapd ", SigningKey: hexKey},
		"signing kms equals runtime": {KEK: hexKey, SigningKMSKeyID: "alias/snapd", RuntimeKMSKeyID: "alias/snapd"},
		"escrow kms factory fails":   {KMSKeyID: "broken", SigningKey: hexKey},
		"signing kms factory fails":  {KEK: hexKey, SigningKMSKeyID: "broken"},
	} {
		if _, _, err := escrow.FromEnv(c, kms); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, k := range []*escrow.KMS{nil, {Signer: kms.Signer}, {Wrapper: kms.Wrapper}} {
		if _, _, err := escrow.FromEnv(escrow.EnvConfig{KMSKeyID: "alias/escrow", SigningKMSKeyID: "alias/sign"}, k); err == nil {
			t.Error("KMS keys accepted without the matching KMS constructor")
		}
	}
	w, signer, err := escrow.FromEnv(escrow.EnvConfig{KEK: " " + hexKey + " ", SigningKey: b64Key}, kms)
	if err != nil || w == nil || signer == nil {
		t.Fatalf("local FromEnv: %v", err)
	}
	asked = nil
	kw, ks, err := escrow.FromEnv(escrow.EnvConfig{KMSKeyID: "alias/escrow", SigningKMSKeyID: "alias/sign", RuntimeKMSKeyID: "alias/snapd"}, kms)
	if err != nil || kw != escrow.Wrapper(local) || ks != escrow.Signer(kmsSigner) || strings.Join(asked, ",") != "sign:alias/sign,wrap:alias/escrow" {
		t.Fatalf("kms FromEnv: %v asked=%v", err, asked)
	}
	ctx := t.Context()
	if err := escrow.Probe(ctx, w, signer); err != nil {
		t.Fatalf("probe: %v", err)
	}
	for name, c := range map[string]struct {
		w escrow.Wrapper
		s escrow.Signer
	}{
		"wrap fails":         {failingWrapper{wrapErr: true}, signer},
		"unwrap fails":       {failingWrapper{}, signer},
		"round trip changes": {failingWrapper{garble: true}, signer},
		"sign fails":         {w, failingSigner{signErr: true}},
		"public key fails":   {w, failingSigner{}},
		"signature mismatch": {w, failingSigner{wrongKey: true}},
	} {
		if err := escrow.Probe(ctx, c.w, c.s); err == nil {
			t.Errorf("probe ignored: %s", name)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := signer.Sign(cancelled, []byte("x")); err == nil {
		t.Fatal("local signer ignored a canceled context")
	}
	if _, err := escrow.Seal(escrow.Recipient{}, []byte("x")); !errors.Is(err, escrow.ErrNotConfigured) {
		t.Fatalf("zero recipient: %v", err)
	}
	id, _ := newIdentity(t)
	if _, err := escrow.OpenItem(id, []byte("not age")); err == nil || errors.Is(err, escrow.ErrWrongRecoveryKey) {
		t.Fatalf("garbage ciphertext: %v", err)
	}
	if _, err := w.Wrap(cancelled, nil, nil); err == nil {
		t.Fatal("wrap ignored canceled context")
	}
	if _, err := w.Unwrap(cancelled, nil, nil); err == nil {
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

// failingSigner is a Signer that fails in a chosen way.
type failingSigner struct{ signErr, wrongKey bool }

// Sign fails when signErr is set.
//
// Purpose: Probe failure paths.
// Inputs: ctx, msg.
// Outputs: A signature from an unrelated key, or an error.
func (f failingSigner) Sign(_ context.Context, msg []byte) ([]byte, error) {
	if f.signErr {
		return nil, errors.New("kms down")
	}
	_, other, _ := ed25519.GenerateKey(nil)
	return ed25519.Sign(other, msg), nil
}

// Public fails unless wrongKey is set, in which case it returns a key that does not match Sign.
//
// Purpose: Probe failure paths.
// Inputs: ctx.
// Outputs: Public key or an error.
func (f failingSigner) Public(context.Context) (ed25519.PublicKey, error) {
	if f.wrongKey {
		pub, _, _ := ed25519.GenerateKey(nil)
		return pub, nil
	}
	return nil, errors.New("access denied")
}
