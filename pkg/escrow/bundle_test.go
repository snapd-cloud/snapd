package escrow_test

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/escrow"
)

// sampleContents builds a bundle input with sealed secrets and plain public items.
//
// Purpose: Mirrors what the engine hands to BuildBundle for one credential environment.
// Inputs: t (*testing.T), rcpt (Recovery Key recipient).
// Outputs: BundleContents ready to build.
func sampleContents(t *testing.T, rcpt escrow.Recipient) escrow.BundleContents {
	t.Helper()
	secret, err := escrow.Seal(rcpt, []byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9"))
	if err != nil {
		t.Fatal(err)
	}
	return escrow.BundleContents{
		BundleID:    "EXP-0043",
		TenantID:    "t1",
		Credential:  "nobu-payflow",
		BankSlug:    "nobu",
		Environment: "production",
		Version:     3,
		Recipient:   rcpt,
		CreatedAt:   time.Date(2026, 12, 22, 9, 40, 0, 0, time.UTC),
		Items: []escrow.BundleItem{
			{Path: escrow.PathClientSecret, Sealed: secret},
			{Path: escrow.PathOurPublicKey, Plain: []byte("-----BEGIN PUBLIC KEY-----\n")},
			{Path: escrow.PathBankClientKey, Plain: []byte("CLIENT-KEY-123")},
		},
		Omitted: []escrow.Omission{
			{Path: escrow.PathOurPrivateKey, Reason: escrow.OmitNotExportable},
			{Path: escrow.PathCallbackSecret, Reason: escrow.OmitNotSealed},
		},
	}
}

// TestBundleRoundTrip checks build, signature verification and opening with the Recovery Key.
//
// Purpose: Proves every item opens to its original bytes and omissions are listed.
// Inputs: t (*testing.T).
// Outputs: None (fails on any mismatch).
func TestBundleRoundTrip(t *testing.T) {
	id, rcpt := newIdentity(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	raw, err := escrow.BuildBundle(t.Context(), sampleContents(t, rcpt), escrow.NewLocalSigner(priv))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("CLIENT-KEY-123")) || bytes.Contains(raw, []byte("9ef0539f")) {
		t.Fatal("bundle leaks plaintext")
	}
	m, err := escrow.ReadManifest(bytes.NewReader(raw), pub)
	if err != nil {
		t.Fatal(err)
	}
	if m.Format != escrow.BundleFormat || m.Credential != "nobu-payflow" || m.Version != 3 || len(m.Items) != 3 || len(m.Omitted) != 2 {
		t.Fatalf("manifest = %+v", m)
	}
	if m.RecipientFingerprint != rcpt.Fingerprint() {
		t.Fatalf("fingerprint = %s", m.RecipientFingerprint)
	}
	opened, err := escrow.OpenBundle(bytes.NewReader(raw), id, pub)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		escrow.PathClientSecret:  "9ef0539f-b84a-4dad-98ef-bb5686006fe9",
		escrow.PathOurPublicKey:  "-----BEGIN PUBLIC KEY-----\n",
		escrow.PathBankClientKey: "CLIENT-KEY-123",
	}
	for p, v := range want {
		if string(opened.Files[p]) != v {
			t.Errorf("%s = %q, want %q", p, opened.Files[p], v)
		}
	}
}

// TestBundleRejectsTampering checks signature and per-item digest enforcement.
//
// Purpose: A modified manifest, item, or a foreign signing key must fail closed.
// Inputs: t (*testing.T).
// Outputs: None (fails if tampering is accepted).
func TestBundleRejectsTampering(t *testing.T) {
	id, rcpt := newIdentity(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	raw, err := escrow.BuildBundle(t.Context(), sampleContents(t, rcpt), escrow.NewLocalSigner(priv))
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, _ := ed25519.GenerateKey(nil)
	if _, err := escrow.OpenBundle(bytes.NewReader(raw), id, otherPub); !errors.Is(err, escrow.ErrBundleSignature) {
		t.Fatalf("foreign key err = %v", err)
	}
	swapped := rewriteEntry(t, raw, "items/"+escrow.PathBankClientKey+".age", func(b []byte) []byte {
		ct, _ := escrow.Seal(rcpt, []byte("ATTACKER"))
		return ct
	})
	if _, err := escrow.OpenBundle(bytes.NewReader(swapped), id, pub); !errors.Is(err, escrow.ErrBundleIntegrity) {
		t.Fatalf("swapped item err = %v", err)
	}
	edited := rewriteEntry(t, raw, "manifest.json", func(b []byte) []byte {
		return bytes.Replace(b, []byte("nobu-payflow"), []byte("nobu-evilflow"), 1)
	})
	if _, err := escrow.ReadManifest(bytes.NewReader(edited), pub); !errors.Is(err, escrow.ErrBundleSignature) {
		t.Fatalf("edited manifest err = %v", err)
	}
	if _, err := escrow.ReadManifest(bytes.NewReader([]byte("not a tar")), pub); !errors.Is(err, escrow.ErrBundleIntegrity) {
		t.Fatalf("garbage err = %v", err)
	}
}

// TestBuildBundleValidatesContents checks BuildBundle input rules.
//
// Purpose: Unknown paths, duplicate paths, and items that are both or neither sealed and plain are rejected.
// Inputs: t (*testing.T).
// Outputs: None (fails if an invalid bundle is built).
func TestBuildBundleValidatesContents(t *testing.T) {
	_, rcpt := newIdentity(t)
	_, priv, _ := ed25519.GenerateKey(nil)
	cases := map[string]func(c *escrow.BundleContents){
		"unknown path": func(c *escrow.BundleContents) { c.Items[1].Path = "../etc/passwd" },
		"duplicate":    func(c *escrow.BundleContents) { c.Items[2].Path = c.Items[1].Path },
		"both":         func(c *escrow.BundleContents) { c.Items[1].Sealed = []byte("x") },
		"neither":      func(c *escrow.BundleContents) { c.Items[1].Plain = nil },
		"secret plain": func(c *escrow.BundleContents) { c.Items[0].Plain, c.Items[0].Sealed = []byte("s"), nil },
		"empty":        func(c *escrow.BundleContents) { c.Items = nil },
	}
	for name, mutate := range cases {
		c := sampleContents(t, rcpt)
		mutate(&c)
		if _, err := escrow.BuildBundle(t.Context(), c, escrow.NewLocalSigner(priv)); !errors.Is(err, escrow.ErrInvalidBundle) {
			t.Errorf("%s: err = %v, want ErrInvalidBundle", name, err)
		}
	}
}

// rewriteEntry copies a bundle tar while transforming one named entry.
//
// Purpose: Simulates an attacker editing a bundle in transit.
// Inputs: t, raw (bundle bytes), name (entry name), edit (transform).
// Outputs: The rewritten bundle bytes.
func rewriteEntry(t *testing.T, raw []byte, name string, edit func([]byte) []byte) []byte {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(raw))
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tr)
		if h.Name == name {
			body = edit(body)
		}
		h.Size = int64(len(body))
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write(body)
	}
	tw.Close()
	return out.Bytes()
}

// TestReadBundleRejectsMalformedArchives covers the fail-closed reader branches.
//
// Purpose: Missing signature, unknown format, injected entries and the wrong Recovery Key all fail.
// Inputs: t (*testing.T).
// Outputs: None.
func TestReadBundleRejectsMalformedArchives(t *testing.T) {
	id, rcpt := newIdentity(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	raw, err := escrow.BuildBundle(t.Context(), sampleContents(t, rcpt), escrow.NewLocalSigner(priv))
	if err != nil {
		t.Fatal(err)
	}
	build := func(entries map[string][]byte) []byte {
		var out bytes.Buffer
		tw := tar.NewWriter(&out)
		for name, body := range entries {
			tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))})
			tw.Write(body)
		}
		tw.Close()
		return out.Bytes()
	}
	if _, err := escrow.ReadManifest(bytes.NewReader(build(map[string][]byte{"manifest.json": []byte("{}")})), pub); !errors.Is(err, escrow.ErrBundleIntegrity) {
		t.Fatalf("no signature: %v", err)
	}
	bogus := []byte(`{"format":"other"}`)
	if _, err := escrow.ReadManifest(bytes.NewReader(build(map[string][]byte{"manifest.json": bogus, "manifest.sig": ed25519.Sign(priv, bogus)})), pub); !errors.Is(err, escrow.ErrBundleIntegrity) {
		t.Fatalf("unknown format: %v", err)
	}
	injected := rewriteEntry(t, raw, "manifest.sig", func(b []byte) []byte { return b })
	var out bytes.Buffer
	out.Write(injected[:len(injected)-1024])
	tw := tar.NewWriter(&out)
	tw.WriteHeader(&tar.Header{Name: "items/evil.sh", Mode: 0o700, Size: 2})
	tw.Write([]byte("hi"))
	tw.Close()
	if _, err := escrow.ReadManifest(bytes.NewReader(out.Bytes()), pub); !errors.Is(err, escrow.ErrBundleIntegrity) {
		t.Fatalf("injected entry: %v", err)
	}
	other, _ := newIdentity(t)
	if _, err := escrow.OpenBundle(bytes.NewReader(raw), other, pub); !errors.Is(err, escrow.ErrWrongRecoveryKey) {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := escrow.OpenBundle(bytes.NewReader(raw), id, pub[:5]); !errors.Is(err, escrow.ErrBundleSignature) {
		t.Fatalf("short verifier: %v", err)
	}
}
