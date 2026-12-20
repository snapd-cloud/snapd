package crypto

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"testing"
)

// Purpose: Ensure failed entropy reads and invalid envelope shapes release no keys or plaintext.
// Inputs: Truncated readers, incomplete envelopes and uninitialized sealer.
// Outputs: Fails on partial key material or accepted invalid inputs.
func TestEnvelopeFailurePaths(t *testing.T) {
	for _, n := range []int{0, AES256KeySize} {
		dek, ct, nonce, err := sealPayload(bytes.NewReader(make([]byte, n)), nil, []byte("example"))
		if err == nil || dek != nil || ct != nil || nonce != nil {
			t.Fatalf("partial seal with %d bytes of entropy", n)
		}
	}
	if _, err := OpenPayloadWithDEK(nil, nil, nil, nil); !errors.Is(err, ErrEnvelopeAuthentication) {
		t.Fatal(err)
	}
	var s EnvelopeSealer
	if _, err := s.WrapDEK(nil, nil, nil, nil); !errors.Is(err, ErrEnvelopeAuthentication) {
		t.Fatal(err)
	}
	if _, err := s.WrapDEK(nil, make([]byte, 32), []byte{1}, []byte{2}); err == nil {
		t.Fatal("uninitialized wrapping key accepted")
	}
	if _, err := openGCM(nil, nil, nil, nil); err == nil {
		t.Fatal("invalid key accepted")
	}
}

// Purpose: Ensure RSA backend and serialization errors are returned to callers.
// Inputs: Standard test key, unsupported key size on import and failed backend operations.
// Outputs: Fails if any error is discarded.
func TestRSAFailurePaths(t *testing.T) {
	failure := errors.New("unavailable")
	check := func(err error) {
		t.Helper()
		if !errors.Is(err, failure) {
			t.Fatal(err)
		}
	}
	_, err := generateRSA(2048, func(io.Reader, int) (*rsa.PrivateKey, error) { return nil, failure })
	check(err)
	key, err := GenerateRSAKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	fail := func(any) ([]byte, error) { return nil, failure }
	_, err = marshalSPKI(&key.PublicKey, fail)
	check(err)
	_, err = marshalPrivate(key, fail)
	check(err)
	_, err = signDigest(key, [32]byte{}, func(io.Reader, *rsa.PrivateKey, crypto.Hash, []byte) ([]byte, error) { return nil, failure })
	check(err)
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	raw := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(weak)})
	if _, err = ParsePrivateKeyPEM(raw); !errors.Is(err, ErrInvalidRSAKey) {
		t.Fatalf("unsupported modulus: %v", err)
	}
}

type brokenArchive struct {
	at   int
	step int
}

// Purpose: Fail one operation during archive generation.
// Inputs: Current operation index.
// Outputs: Error only at the selected index.
func (a *brokenArchive) next() error {
	a.step++
	if a.step == a.at {
		return io.ErrShortWrite
	}
	return nil
}

// Purpose: Model creation of ZIP entries.
// Inputs: Entry name.
// Outputs: Writer and simulated creation error.
func (a *brokenArchive) Create(string) (io.Writer, error) { return a, a.next() }

// Purpose: Model a ZIP entry write.
// Inputs: Entry content.
// Outputs: Written byte count or short write.
func (a *brokenArchive) Write(p []byte) (int, error) {
	if err := a.next(); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Purpose: Model archive finalization.
// Inputs: Archive state.
// Outputs: Simulated close error.
func (a *brokenArchive) Close() error { return a.next() }

// Purpose: Check every archive failure propagates including finalization.
// Inputs: Writer that fails at each of five output steps.
// Outputs: Fails if the bundle can appear complete after an I/O failure.
func TestArchiveErrors(t *testing.T) {
	for i := range 5 {
		if err := writeBundle(&brokenArchive{at: i + 1}, []byte("pem"), []byte("manifest")); !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("operation %d: %v", i, err)
		}
	}
}

// Purpose: Prevent a partial archive and fingerprint from being released on close failure.
// Inputs: Test key and a failing archive writer.
// Outputs: Fails on a partial bank bundle.
func TestBundleRelease(t *testing.T) {
	key, err := GenerateRSAKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	data, fp, err := buildBundle("example", "sandbox", &key.PublicKey, new(bytes.Buffer), &brokenArchive{at: 5})
	if err == nil || data != nil || fp != "" {
		t.Fatal("partial bundle")
	}
}
