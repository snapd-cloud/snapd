package provider

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
)

// Purpose: Verify transport, response decoding and KMS identity failures are surfaced.
// Inputs: Local HTTP fixture with invalid ciphertext, plaintext and alias responses.
// Outputs: Fails if invalid key material is returned or a failed operation appears successful.
func TestKMSResponseFailures(t *testing.T) {
	ctx := t.Context()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.CreateKey":
			io.WriteString(w, `{"KeyMetadata":{"KeyId":"example"}}`)
		case "TrentService.CreateAlias":
			w.WriteHeader(403)
		case "TrentService.Encrypt":
			io.WriteString(w, `{"CiphertextBlob":"YWJj"}`)
		case "short":
			w.Header().Set("Content-Length", "20")
			io.WriteString(w, "{}")
		case "bad":
			io.WriteString(w, "[")
		default:
			io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(srv.Close)
	v, err := NewAWSKMSVault(AWSKMSConfig{KeyID: "example", EndpointURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	fail := func(err error) {
		t.Helper()
		if err == nil {
			t.Fatal("expected KMS failure")
		}
	}
	if kmsKeyIDMatches("", "example") || !kmsKeyIDMatches("arn:aws:kms:region:1:key/example", "example") || !kmsKeyIDMatches("example", "arn:aws:kms:region:1:key/example") {
		t.Fatal("KMS ID normalization")
	}
	_, _, err = v.CreateCustomerMasterKey(ctx, "tenant", "")
	fail(err)
	_, err = v.Health(ctx)
	fail(err)
	_, err = v.CreateRSA(ctx, CreateRSARequest{Bits: 123})
	fail(err)
	_, err = v.ProvisionHMAC(ctx, ProvisionHMACRequest{})
	fail(err)
	for _, target := range []string{"short", "bad"} {
		fail(v.callTrent(ctx, target, struct{}{}, new(map[string]string)))
	}
	fail(v.callTrent(ctx, "invalid", make(chan int), nil))
	_, err = v.openRSAPrivateKey(ctx, nil, snapcrypto.EnvelopeRecord{})
	fail(err)
	_, err = v.UnwrapEnvelopeDEK(ctx, nil, snapcrypto.EnvelopeRecord{})
	fail(err)
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = v.UnwrapEnvelopeDEK(cancelCtx, nil, snapcrypto.EnvelopeRecord{})
	fail(err)
	v.endpointURL = "http://["
	fail(v.callTrent(ctx, "invalid", struct{}{}, nil))
	v.endpointURL = srv.URL
	srv.Close()
	fail(v.callTrent(ctx, "closed", struct{}{}, nil))
}

// Purpose: Reject incomplete AWS replies and encrypted payloads containing non-RSA data.
// Inputs: Loopback KMS endpoint and locally generated, synthetic envelopes.
// Outputs: Fails on returned keys, MACs or aliases after provider errors.
func TestKMSInvalidEnvelopes(t *testing.T) {
	ctx := t.Context()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "{}") }))
	defer srv.Close()
	v, err := NewAWSKMSVault(AWSKMSConfig{EndpointURL: srv.URL, KeyID: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = v.CreateCustomerMasterKey(ctx, "", ""); err == nil {
		t.Fatal("empty key ID")
	}
	if _, err = v.CreateRSA(ctx, CreateRSARequest{}); err == nil {
		t.Fatal("invalid ciphertext")
	}
	ref := ProviderKeyRef{KeyID: "bad"}
	v.entries[ref.String()] = storedEntry{envelope: []byte("bad")}
	if _, err = v.MAC(ctx, ref, nil); err == nil {
		t.Fatal("MAC succeeded")
	}
	dek, ct, nonce, err := snapcrypto.SealPayloadWithRandomDEK(nil, []byte("not PEM"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(dek)
	responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := json.Marshal(map[string][]byte{"Plaintext": dek})
		w.Write(raw)
	}))
	defer responder.Close()
	v.endpointURL = responder.URL
	rec := snapcrypto.EnvelopeRecord{Version: snapcrypto.EnvelopeVersionAWSKMS, KEKID: "test", WrappedDEK: []byte{1}, PayloadNonce: nonce, Ciphertext: ct}
	if _, err = v.openRSAPrivateKey(ctx, nil, rec); err == nil {
		t.Fatal("non-RSA payload")
	}
	rec.PayloadNonce = nil
	if _, err = v.openRSAPrivateKey(ctx, nil, rec); !errors.Is(err, snapcrypto.ErrEnvelopeAuthentication) {
		t.Fatal(err)
	}
}

// Purpose: Check local provider cancellation, integrity checks and metadata failures.
// Inputs: Ephemeral test KEK, malformed envelopes and controlled seal errors.
// Outputs: Fails if corrupt payloads can be rewrapped or signed.
func TestLocalProviderErrors(t *testing.T) {
	ctx := t.Context()
	v, err := NewLocalVaultFromEnv("", "test", strings.Repeat("33", 32))
	if err != nil || v.KEKID() != "test" {
		t.Fatal(err)
	}
	fail := func(err error) {
		t.Helper()
		if err == nil {
			t.Fatal("expected failure")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = v.UnwrapEnvelopeDEK(cancelled, nil, snapcrypto.EnvelopeRecord{})
	fail(err)
	_, err = v.WrapEnvelopeDEK(cancelled, nil, nil, nil, nil)
	fail(err)
	_, err = v.WrapEnvelopeDEK(ctx, nil, nil, nil, nil)
	fail(err)
	if !bytes.Equal(ScopeAADForTenant("default", "c", "e", "d", "r"), ScopeAAD("c", "e", "d", "r")) {
		t.Fatal("default scope differs")
	}
	rec, err := v.sealer.Seal(nil, []byte("invalid PEM"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rec)
	_, err = v.SignRSAEnvelope(ctx, nil, raw, [32]byte{})
	fail(err)
	_, err = RewrapEnvelopeJSON(ctx, []byte("other"), raw, v, v)
	fail(err)
	rec.Ciphertext = nil
	raw, _ = json.Marshal(rec)
	_, err = RewrapEnvelopeJSON(ctx, nil, raw, v, v)
	fail(err)
	ref := ProviderKeyRef{KeyID: "bad"}
	v.entries[ref.String()] = storedEntry{envelope: raw}
	_, err = v.MAC(ctx, ref, nil)
	fail(err)
	_, err = newLocalVault("local-vault", "test", nil)
	fail(err)
	_, err = (&LocalVault{sealer: new(snapcrypto.EnvelopeSealer)}).Health(ctx)
	fail(err)
	_, err = v.probe(func([]byte, snapcrypto.EnvelopeRecord) ([]byte, error) { return nil, io.ErrClosedPipe })
	fail(err)
	_, err = packageRSA(&rsa.PrivateKey{}, nil, nil)
	fail(err)
	key, err := snapcrypto.GenerateRSAKeyPair(2048)
	if err != nil {
		t.Fatal(err)
	}
	_, err = packageRSA(key, func([]byte) ([]byte, error) { return nil, io.ErrClosedPipe }, nil)
	fail(err)
}
