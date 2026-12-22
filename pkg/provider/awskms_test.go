package provider_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/snapd-cloud/snapd/pkg/provider"
)

// fakeFlociKMS implements an in-process AWS KMS / Floci JSON-RPC 1.1 (`TrentService.*`) test server.
type fakeFlociKMS struct {
	mu           sync.RWMutex
	keys         map[string][]byte
	descriptions map[string]string
	aliases      map[string]string
	nextSeq      int

	encryptCalls atomic.Int64
	decryptCalls atomic.Int64
	failNext     atomic.Bool
}

// newFakeFlociKMS creates an initialized fake AWS KMS / Floci test double with a default shared CMK.
//
// Purpose: Simulates AWS KMS / Floci JSON-RPC 1.1 TrentService operations and tracks Decrypt call counts for cache tests.
// Inputs: initialKeyID (bootstrap CMK identifier).
// Outputs: (*fakeFlociKMS, *httptest.Server) ready for HTTP requests.
func newFakeFlociKMS(initialKeyID string) (*fakeFlociKMS, *httptest.Server) {
	raw := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, raw)
	f := &fakeFlociKMS{
		keys:         map[string][]byte{initialKeyID: raw},
		descriptions: map[string]string{initialKeyID: "bootstrap-shared-kek"},
		aliases:      make(map[string]string),
	}
	srv := httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	return f, srv
}

// resolveKeyID resolves an alias, ARN, or raw KeyId to the underlying fake CMK identifier.
//
// Purpose: Emulates AWS KMS / Floci key resolution across KeyId, Key ARN, and `alias/...` identifiers.
// Inputs: rawID (caller-supplied KeyId, ARN, or alias).
// Outputs: (resolved KeyId, raw 32-byte key material, found boolean).
func (f *fakeFlociKMS) resolveKeyID(rawID string) (string, []byte, bool) {
	id := strings.TrimSpace(rawID)
	if target, ok := f.aliases[id]; ok {
		id = target
	}
	if _, after, ok := strings.Cut(id, ":key/"); ok {
		id = after
	}
	raw, ok := f.keys[id]
	return id, raw, ok
}

// contextAAD encodes an AWS KMS EncryptionContext map deterministically into authenticated bytes.
//
// Purpose: Enforces AWS KMS EncryptionContext binding on simulated Encrypt and Decrypt operations.
// Inputs: keyID (resolved CMK ID), ctxMap (EncryptionContext string map).
// Outputs: Deterministic UTF-8 byte slice bound to keyID and snapd_aad.
func contextAAD(keyID string, ctxMap map[string]string) []byte {
	return fmt.Appendf(nil, "cmk=%s|snapd_aad=%s", keyID, ctxMap["snapd_aad"])
}

// serveHTTP handles AWS KMS JSON-RPC 1.1 TrentService actions and validates SigV4 headers.
//
// Purpose: HTTP handler for simulated Floci / AWS KMS endpoints used in unit and re-wrap tests.
// Inputs: w (http.ResponseWriter), r (*http.Request).
// Outputs: Writes JSON-RPC 1.1 response or AWS-style error JSON.
func (f *fakeFlociKMS) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	if f.failNext.Swap(false) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"__type":"KMSInternalException","message":"simulated kms fault"}`))
		return
	}
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "AWS4-HMAC-SHA256 Credential=") || r.Header.Get("X-Amz-Date") == "" {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"__type":"MissingAuthenticationTokenException"}`))
		return
	}
	body, _ := io.ReadAll(r.Body)
	target := r.Header.Get("X-Amz-Target")

	switch target {
	case "TrentService.CreateKey":
		var req struct {
			Description string `json:"Description"`
		}
		_ = json.Unmarshal(body, &req)
		raw := make([]byte, 32)
		_, _ = io.ReadFull(rand.Reader, raw)

		f.mu.Lock()
		f.nextSeq++
		keyID := fmt.Sprintf("cmk-ded-%04d", f.nextSeq)
		f.keys[keyID] = raw
		f.descriptions[keyID] = req.Description
		f.mu.Unlock()

		arn := "arn:aws:kms:ap-southeast-3:000000000000:key/" + keyID
		resp, _ := json.Marshal(map[string]any{
			"KeyMetadata": map[string]any{
				"KeyId":       keyID,
				"Arn":         arn,
				"Description": req.Description,
				"Enabled":     true,
				"KeyState":    "Enabled",
			},
		})
		_, _ = w.Write(resp)

	case "TrentService.CreateAlias":
		var req struct {
			AliasName   string `json:"AliasName"`
			TargetKeyId string `json:"TargetKeyId"`
		}
		_ = json.Unmarshal(body, &req)
		f.mu.Lock()
		f.aliases[req.AliasName] = req.TargetKeyId
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)

	case "TrentService.DescribeKey":
		var req struct {
			KeyId string `json:"KeyId"`
		}
		_ = json.Unmarshal(body, &req)
		f.mu.RLock()
		resolvedID, _, ok := f.resolveKeyID(req.KeyId)
		desc := f.descriptions[resolvedID]
		f.mu.RUnlock()
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"NotFoundException"}`))
			return
		}
		resp, _ := json.Marshal(map[string]any{
			"KeyMetadata": map[string]any{
				"KeyId":       resolvedID,
				"Arn":         "arn:aws:kms:ap-southeast-3:000000000000:key/" + resolvedID,
				"Description": desc,
				"Enabled":     true,
				"KeyState":    "Enabled",
			},
		})
		_, _ = w.Write(resp)

	case "TrentService.Encrypt":
		f.encryptCalls.Add(1)
		var req struct {
			KeyId             string            `json:"KeyId"`
			Plaintext         string            `json:"Plaintext"`
			EncryptionContext map[string]string `json:"EncryptionContext"`
		}
		_ = json.Unmarshal(body, &req)
		f.mu.RLock()
		resolvedID, rawKey, ok := f.resolveKeyID(req.KeyId)
		f.mu.RUnlock()
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"NotFoundException"}`))
			return
		}
		pt, err := base64.StdEncoding.DecodeString(req.Plaintext)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"ValidationException"}`))
			return
		}
		block, _ := aes.NewCipher(rawKey)
		gcm, _ := cipher.NewGCM(block)
		nonce := make([]byte, gcm.NonceSize())
		_, _ = io.ReadFull(rand.Reader, nonce)
		sealed := gcm.Seal(nil, nonce, pt, contextAAD(resolvedID, req.EncryptionContext))

		// Prefix ciphertext blob with resolvedID + ":" so Decrypt also verifies key ownership like real AWS KMS / Floci.
		wireBlob := fmt.Appendf(nil, "%s:", resolvedID)
		wireBlob = append(wireBlob, nonce...)
		wireBlob = append(wireBlob, sealed...)
		resp, _ := json.Marshal(map[string]any{
			"CiphertextBlob": base64.StdEncoding.EncodeToString(wireBlob),
			"KeyId":          "arn:aws:kms:ap-southeast-3:000000000000:key/" + resolvedID,
		})
		_, _ = w.Write(resp)

	case "TrentService.Decrypt":
		f.decryptCalls.Add(1)
		var req struct {
			KeyId             string            `json:"KeyId"`
			CiphertextBlob    string            `json:"CiphertextBlob"`
			EncryptionContext map[string]string `json:"EncryptionContext"`
		}
		_ = json.Unmarshal(body, &req)
		wireBlob, err := base64.StdEncoding.DecodeString(req.CiphertextBlob)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"InvalidCiphertextException"}`))
			return
		}
		keyPrefix, rawCipher, hasSep := bytes.Cut(wireBlob, []byte(":"))
		if !hasSep {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"InvalidCiphertextException"}`))
			return
		}
		blobKeyID := string(keyPrefix)
		f.mu.RLock()
		reqKeyID, _, reqHasKey := f.resolveKeyID(req.KeyId)
		_, rawKey, ok := f.resolveKeyID(blobKeyID)
		f.mu.RUnlock()
		if !ok || (strings.TrimSpace(req.KeyId) != "" && (!reqHasKey || reqKeyID != blobKeyID)) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"IncorrectKeyException"}`))
			return
		}
		block, _ := aes.NewCipher(rawKey)
		gcm, _ := cipher.NewGCM(block)
		if len(rawCipher) < gcm.NonceSize() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"InvalidCiphertextException"}`))
			return
		}
		nonce := rawCipher[:gcm.NonceSize()]
		ct := rawCipher[gcm.NonceSize():]
		pt, err := gcm.Open(nil, nonce, ct, contextAAD(blobKeyID, req.EncryptionContext))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"InvalidCiphertextException"}`))
			return
		}
		resp, _ := json.Marshal(map[string]any{
			"Plaintext": base64.StdEncoding.EncodeToString(pt),
			"KeyId":     "arn:aws:kms:ap-southeast-3:000000000000:key/" + blobKeyID,
		})
		_, _ = w.Write(resp)

	default:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"__type":"UnknownOperationException"}`))
	}
}

// TestAWSKMSVaultLifecycleNoKeyCacheAndZeroDowntimeRewrap verifies AWS KMS / Floci sealing, per-call unwrapping, and zero-downtime DEK re-wrapping.
//
// Purpose: Validates AWSKMSVault against Nobu golden vectors, a fresh KMS unwrap on every signature (no DEK or private key cache), and Shared <-> Dedicated CMK re-wrapping.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestAWSKMSVaultLifecycleNoKeyCacheAndZeroDowntimeRewrap(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	fakeKMS, srv := newFakeFlociKMS("cmk-shared-pool-01")
	defer srv.Close()

	sharedVault, err := provider.NewAWSKMSVault(provider.AWSKMSConfig{
		EndpointURL:     srv.URL,
		Region:          "ap-southeast-3",
		KeyID:           "cmk-shared-pool-01",
		AccessKeyID:     "test",
		SecretAccessKey: "test",
		SessionToken:    "tok-optional",
	})
	if err != nil {
		t.Fatalf("NewAWSKMSVault failed: %v", err)
	}

	caps, err := sharedVault.Capabilities(ctx)
	if err != nil || caps.ProviderName != provider.ProviderAWSKMS || !caps.SupportsRSASign || !caps.SupportsHMACEnvelope {
		t.Fatalf("unexpected capabilities: %+v err=%v", caps, err)
	}

	health, err := sharedVault.Health(ctx)
	if err != nil || !health.Sealed || health.Provider != provider.ProviderAWSKMS {
		t.Fatalf("Health failed: %+v err=%v", health, err)
	}

	// 1. RSA-2048 creation, ref signing, envelope signing; key material is never kept between calls.
	aadRSA := provider.ScopeAADForTenant("ws-acme", "nobu-qris", "sandbox", "OUTBOUND", "rsa_b2b")
	createdRSA, err := sharedVault.CreateRSA(ctx, provider.CreateRSARequest{
		KeyID:    "rsa-ws-acme",
		Version:  "1",
		Bits:     2048,
		ScopeAAD: aadRSA,
	})
	if err != nil {
		t.Fatalf("CreateRSA failed: %v", err)
	}

	digest := sha256.Sum256([]byte("acme-client|2026-12-19T12:00:00+07:00"))
	beforeDec := fakeKMS.decryptCalls.Load()
	sigRSA1, err := sharedVault.SignRSAEnvelope(ctx, aadRSA, createdRSA.EncryptedEnvelope, digest)
	if err != nil {
		t.Fatalf("SignRSAEnvelope #1 failed: %v", err)
	}
	afterFirstDec := fakeKMS.decryptCalls.Load()
	if afterFirstDec != beforeDec+1 {
		t.Fatalf("expected 1 KMS Decrypt call, got delta=%d", afterFirstDec-beforeDec)
	}

	// Neither the DEK nor the parsed private key is cached: every signature unwraps through KMS again.
	sigRSA2, err := sharedVault.SignRSAEnvelope(ctx, aadRSA, createdRSA.EncryptedEnvelope, digest)
	if err != nil || !bytes.Equal(sigRSA1, sigRSA2) {
		t.Fatalf("SignRSAEnvelope #2 mismatch: err=%v", err)
	}
	if fakeKMS.decryptCalls.Load() != afterFirstDec+1 {
		t.Fatalf("expected a fresh KMS Decrypt for the second signature, got delta=%d", fakeKMS.decryptCalls.Load()-afterFirstDec)
	}

	// Ref-based SignRSA and PublicKey must also succeed.
	sigRef, err := sharedVault.SignRSA(ctx, createdRSA.Ref, digest)
	if err != nil || !bytes.Equal(sigRef, sigRSA1) {
		t.Fatalf("SignRSA by ref mismatch: err=%v", err)
	}
	if pub, err := sharedVault.PublicKey(ctx, createdRSA.Ref); err != nil || pub == nil {
		t.Fatalf("PublicKey failed: %v", err)
	}

	// Wrong AAD must fail closed.
	wrongAAD := provider.ScopeAADForTenant("ws-other", "nobu-qris", "sandbox", "OUTBOUND", "rsa_b2b")
	if _, err := sharedVault.SignRSAEnvelope(ctx, wrongAAD, createdRSA.EncryptedEnvelope, digest); err == nil {
		t.Fatal("expected cross-tenant AAD mismatch to fail closed")
	}

	// 2. Nobu 36-byte UUID Golden Vector on AWSKMSVault.
	aadHMAC := provider.ScopeAADForTenant("ws-acme", "nobu-qris", "sandbox", "OUTBOUND", "hmac_service")
	provHMAC, err := sharedVault.ProvisionHMAC(ctx, provider.ProvisionHMACRequest{
		KeyID:       "hmac-ws-acme",
		Version:     "1",
		SecretBytes: []byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9"),
		ScopeAAD:    aadHMAC,
	})
	if err != nil {
		t.Fatalf("ProvisionHMAC failed: %v", err)
	}
	sts := []byte("POST:/v0.1/emoney/account-inquiry/:Oh5ESxfUAgKuGQde0w3E627SGpHGJfk1F1NR8gLUFsNlPDt1kA2R2G:ee73d251b890850ac6302e10b07ce76e94738abf7494f426cd40d2a0c43b06b9:2022-02-25T17:13:45+07:00")
	wantSig := "PdNqt5DmWY/pVEB20cI4L9ClQK1jJs0MB0WDb+d+iIgbTB8uNT9HXQgf/Jk7K+Zk3Q/WsJbqiOE0yYmur4+uPA=="

	beforeHMAC := fakeKMS.decryptCalls.Load()
	gotSig, err := sharedVault.SignHMACEnvelopeBase64(ctx, aadHMAC, provHMAC.EncryptedEnvelope, sts)
	if err != nil || gotSig != wantSig {
		t.Fatalf("AWSKMSVault Nobu golden vector mismatch: got=%q err=%v", gotSig, err)
	}
	if ok, err := sharedVault.VerifyHMACEnvelopeBase64(ctx, aadHMAC, provHMAC.EncryptedEnvelope, sts, wantSig); err != nil || !ok {
		t.Fatalf("VerifyHMACEnvelopeBase64 failed: ok=%v err=%v", ok, err)
	}
	if fakeKMS.decryptCalls.Load() != beforeHMAC+2 {
		t.Fatalf("HMAC secrets must not be cached: expected 2 KMS Decrypt calls, got %d", fakeKMS.decryptCalls.Load()-beforeHMAC)
	}
	macRaw, err := sharedVault.MAC(ctx, provHMAC.Ref, sts)
	if err != nil || base64.StdEncoding.EncodeToString(macRaw) != wantSig {
		t.Fatalf("MAC by ref failed: err=%v", err)
	}
	if ok, err := sharedVault.VerifyMAC(ctx, provHMAC.Ref, sts, macRaw); err != nil || !ok {
		t.Fatalf("VerifyMAC by ref failed: ok=%v err=%v", ok, err)
	}

	// 3. Provision a Dedicated Per-Client CMK (Upgrade: Shared -> Dedicated) & Rewrap Envelopes Zero-Downtime!
	dedKeyID, dedARN, err := sharedVault.CreateCustomerMasterKey(ctx, "alias/snapd-tenant-ws-acme", "Dedicated CMK for ws-acme")
	if err != nil || dedKeyID == "" || !strings.Contains(dedARN, dedKeyID) {
		t.Fatalf("CreateCustomerMasterKey failed: keyID=%q arn=%q err=%v", dedKeyID, dedARN, err)
	}
	meta, err := sharedVault.DescribeKey(ctx, "alias/snapd-tenant-ws-acme")
	if err != nil || meta.KeyID != dedKeyID || !meta.Enabled {
		t.Fatalf("DescribeKey by alias failed: %+v err=%v", meta, err)
	}

	dedicatedVault, err := sharedVault.CloneForKey(dedKeyID)
	if err != nil {
		t.Fatalf("CloneForKey failed: %v", err)
	}

	rewrappedRSA, err := provider.RewrapEnvelopeJSON(ctx, aadRSA, createdRSA.EncryptedEnvelope, sharedVault, dedicatedVault)
	if err != nil {
		t.Fatalf("RewrapEnvelopeJSON RSA (Shared -> Dedicated) failed: %v", err)
	}
	rewrappedHMAC, err := provider.RewrapEnvelopeJSON(ctx, aadHMAC, provHMAC.EncryptedEnvelope, sharedVault, dedicatedVault)
	if err != nil {
		t.Fatalf("RewrapEnvelopeJSON HMAC (Shared -> Dedicated) failed: %v", err)
	}

	// Old Shared vault must NOT be able to decrypt the client's Dedicated CMK envelope!
	if _, err := sharedVault.SignHMACEnvelopeBase64(ctx, aadHMAC, rewrappedHMAC, sts); err == nil {
		t.Fatal("expected Shared CMK to fail opening Dedicated CMK envelope")
	}

	// Dedicated vault produces the EXACT same RSA & HMAC signatures without changing underlying key material!
	dedRSASig, err := dedicatedVault.SignRSAEnvelope(ctx, aadRSA, rewrappedRSA, digest)
	if err != nil || !bytes.Equal(dedRSASig, sigRSA1) {
		t.Fatalf("Dedicated CMK RSA signature parity failed: err=%v", err)
	}
	dedHMACSig, err := dedicatedVault.SignHMACEnvelopeBase64(ctx, aadHMAC, rewrappedHMAC, sts)
	if err != nil || dedHMACSig != wantSig {
		t.Fatalf("Dedicated CMK HMAC golden vector parity failed: got=%q err=%v", dedHMACSig, err)
	}

	// 4. Downgrade path: Rewrap from Dedicated CMK -> Shared Pool CMK (and also verify LocalVault <-> AWSKMSVault interoperability).
	downgradedHMAC, err := provider.RewrapEnvelopeJSON(ctx, aadHMAC, rewrappedHMAC, dedicatedVault, sharedVault)
	if err != nil {
		t.Fatalf("RewrapEnvelopeJSON HMAC (Dedicated -> Shared) failed: %v", err)
	}
	downSig, err := sharedVault.SignHMACEnvelopeBase64(ctx, aadHMAC, downgradedHMAC, sts)
	if err != nil || downSig != wantSig {
		t.Fatalf("Shared CMK post-downgrade HMAC parity failed: got=%q err=%v", downSig, err)
	}

	localHex := hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	localVault, err := provider.NewLocalVaultFromEnv("local-vault", "local-shared-kek", localHex)
	if err != nil {
		t.Fatalf("NewLocalVaultFromEnv failed: %v", err)
	}
	crossToLocal, err := provider.RewrapEnvelopeJSON(ctx, aadHMAC, downgradedHMAC, sharedVault, localVault)
	if err != nil {
		t.Fatalf("RewrapEnvelopeJSON AWSKMS -> LocalVault failed: %v", err)
	}
	localSig, err := localVault.SignHMACEnvelopeBase64(ctx, aadHMAC, crossToLocal, sts)
	if err != nil || localSig != wantSig {
		t.Fatalf("LocalVault rewrapped HMAC parity failed: got=%q err=%v", localSig, err)
	}
	crossBackToAWS, err := provider.RewrapEnvelopeJSON(ctx, aadHMAC, crossToLocal, localVault, dedicatedVault)
	if err != nil {
		t.Fatalf("RewrapEnvelopeJSON LocalVault -> AWSKMS failed: %v", err)
	}
	backSig, err := dedicatedVault.SignHMACEnvelopeBase64(ctx, aadHMAC, crossBackToAWS, sts)
	if err != nil || backSig != wantSig {
		t.Fatalf("AWSKMSVault cross-back HMAC parity failed: got=%q err=%v", backSig, err)
	}

	// Disable and ScheduleDestroy on AWSKMSVault references.
	if err := sharedVault.Disable(ctx, provHMAC.Ref); err != nil {
		t.Fatalf("Disable failed: %v", err)
	}
	if _, err := sharedVault.MAC(ctx, provHMAC.Ref, sts); err == nil {
		t.Fatal("expected MAC on disabled ref to fail")
	}
	if err := sharedVault.ScheduleDestroy(ctx, provHMAC.Ref); err != nil {
		t.Fatalf("ScheduleDestroy failed: %v", err)
	}
}

// TestAWSKMSVaultEnvBootstrapErrorBranchesAndLiveFloci exercises env bootstrap, error branches, and optional live Floci KMS.
//
// Purpose: Covers fail-closed error handling, context cancellation, invalid inputs, and live Floci container compatibility.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestAWSKMSVaultEnvBootstrapErrorBranchesAndLiveFloci(t *testing.T) {
	ctx := t.Context()
	fakeKMS, srv := newFakeFlociKMS("cmk-env-01")
	defer srv.Close()

	// Validation error branches.
	if _, err := provider.NewAWSKMSVault(provider.AWSKMSConfig{EndpointURL: srv.URL}); err == nil {
		t.Fatal("expected error when KeyID is empty")
	}
	if _, err := provider.NewAWSKMSVault(provider.AWSKMSConfig{EndpointURL: "://bad-url", KeyID: "k"}); err == nil {
		t.Fatal("expected error for malformed EndpointURL")
	}

	t.Setenv("SNAP_KMS_KEY_ID", "cmk-env-01")
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_REGION", "ap-southeast-3")
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	vault, err := provider.NewAWSKMSVaultFromEnv()
	if err != nil {
		t.Fatalf("NewAWSKMSVaultFromEnv failed: %v", err)
	}
	if vault.KEKID() != "cmk-env-01" {
		t.Fatalf("unexpected KEKID: %s", vault.KEKID())
	}
	if _, err := vault.CloneForKey(""); err == nil {
		t.Fatal("expected error cloning with empty keyID")
	}

	// Simulated upstream KMS HTTP 500 fault on Health / CreateRSA / ProvisionHMAC.
	fakeKMS.failNext.Store(true)
	if _, err := vault.Health(ctx); err == nil {
		t.Fatal("expected Health to fail when KMS returns 500")
	}
	fakeKMS.failNext.Store(true)
	if _, _, err := vault.CreateCustomerMasterKey(ctx, "alias/fail", "fail"); err == nil {
		t.Fatal("expected CreateCustomerMasterKey to fail on KMS 500")
	}
	if _, err := vault.DescribeKey(ctx, "nonexistent-cmk"); err == nil {
		t.Fatal("expected DescribeKey to fail on unknown key")
	}
	if _, err := provider.RewrapEnvelopeJSON(ctx, []byte("aad"), []byte("{invalid-json"), vault, vault); err == nil {
		t.Fatal("expected RewrapEnvelopeJSON to fail on malformed JSON")
	}
	if _, err := provider.RewrapEnvelopeJSON(ctx, []byte("aad"), []byte("{}"), nil, vault); err == nil {
		t.Fatal("expected RewrapEnvelopeJSON to fail on nil source")
	}

	// Provision an HMAC entry on vault to exercise PublicKey-on-HMAC and canceled runtime paths.
	hmacEntry, err := vault.ProvisionHMAC(ctx, provider.ProvisionHMACRequest{
		KeyID:       "hmac-branch-test",
		SecretBytes: []byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9"),
		ScopeAAD:    []byte("branch-aad"),
	})
	if err != nil {
		t.Fatalf("ProvisionHMAC failed: %v", err)
	}
	if _, err := vault.PublicKey(ctx, hmacEntry.Ref); err == nil {
		t.Fatal("expected PublicKey error on HMAC entry")
	}
	// A vault bootstrapped from the environment keeps no key material between calls either.
	beforeEnvDec := fakeKMS.decryptCalls.Load()
	for range 2 {
		if _, err := vault.SignHMACEnvelopeBase64(ctx, []byte("branch-aad"), hmacEntry.EncryptedEnvelope, []byte("m")); err != nil {
			t.Fatalf("SignHMACEnvelopeBase64 failed: %v", err)
		}
	}
	if fakeKMS.decryptCalls.Load() != beforeEnvDec+2 {
		t.Fatalf("env vault must not cache DEKs: expected 2 KMS Decrypt calls, got %d", fakeKMS.decryptCalls.Load()-beforeEnvDec)
	}
	if _, err := vault.SignRSAEnvelope(ctx, []byte("branch-aad"), []byte("{bad"), [32]byte{}); err == nil {
		t.Fatal("expected SignRSAEnvelope error on invalid JSON")
	}
	if _, err := vault.SignHMACEnvelopeBase64(ctx, []byte("branch-aad"), []byte("{bad"), []byte("m")); err == nil {
		t.Fatal("expected SignHMACEnvelopeBase64 error on invalid JSON")
	}
	if _, err := vault.VerifyHMACEnvelopeBase64(ctx, []byte("branch-aad"), []byte("{bad"), []byte("m"), "AAAA"); err == nil {
		t.Fatal("expected VerifyHMACEnvelopeBase64 error on invalid JSON")
	}
	if _, err := vault.WrapEnvelopeDEK(ctx, []byte("aad"), []byte("short"), []byte("ct"), []byte("nonce")); err == nil {
		t.Fatal("expected WrapEnvelopeDEK error on short DEK")
	}

	// Missing ref and canceled context branches.
	missingRef := provider.ProviderKeyRef{Provider: provider.ProviderAWSKMS, KeyID: "missing", Version: "1"}
	if _, err := vault.SignRSA(ctx, missingRef, [32]byte{}); err == nil {
		t.Fatal("expected SignRSA missing ref error")
	}
	if _, err := vault.VerifyMAC(ctx, missingRef, []byte("m"), []byte("mac")); err == nil {
		t.Fatal("expected VerifyMAC missing ref error")
	}
	if _, err := vault.PublicKey(ctx, missingRef); err == nil {
		t.Fatal("expected PublicKey missing ref error")
	}
	if err := vault.Disable(ctx, missingRef); err == nil {
		t.Fatal("expected Disable missing ref error")
	}
	if err := vault.ScheduleDestroy(ctx, missingRef); err == nil {
		t.Fatal("expected ScheduleDestroy missing ref error")
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := vault.Capabilities(canceledCtx); err == nil {
		t.Fatal("expected canceled Capabilities error")
	}
	if _, err := vault.Health(canceledCtx); err == nil {
		t.Fatal("expected canceled Health error")
	}
	if _, err := vault.CreateRSA(canceledCtx, provider.CreateRSARequest{KeyID: "k"}); err == nil {
		t.Fatal("expected canceled CreateRSA error")
	}
	if _, err := vault.ProvisionHMAC(canceledCtx, provider.ProvisionHMACRequest{KeyID: "k", SecretBytes: []byte("1234567890123456")}); err == nil {
		t.Fatal("expected canceled ProvisionHMAC error")
	}
	if _, err := vault.SignRSAEnvelope(canceledCtx, nil, nil, [32]byte{}); err == nil {
		t.Fatal("expected canceled SignRSAEnvelope error")
	}
	if _, err := vault.MAC(canceledCtx, hmacEntry.Ref, []byte("m")); err == nil {
		t.Fatal("expected canceled MAC error")
	}
	if _, err := vault.SignHMACEnvelopeBase64(canceledCtx, nil, nil, nil); err == nil {
		t.Fatal("expected canceled SignHMACEnvelopeBase64 error")
	}
	if _, err := vault.VerifyHMACEnvelopeBase64(canceledCtx, nil, nil, nil, ""); err == nil {
		t.Fatal("expected canceled VerifyHMACEnvelopeBase64 error")
	}
	if _, err := vault.PublicKey(canceledCtx, hmacEntry.Ref); err == nil {
		t.Fatal("expected canceled PublicKey error")
	}
	if err := vault.Disable(canceledCtx, hmacEntry.Ref); err == nil {
		t.Fatal("expected canceled Disable error")
	}
	if err := vault.ScheduleDestroy(canceledCtx, hmacEntry.Ref); err == nil {
		t.Fatal("expected canceled ScheduleDestroy error")
	}
	if _, err := vault.WrapEnvelopeDEK(canceledCtx, nil, nil, nil, nil); err == nil {
		t.Fatal("expected canceled WrapEnvelopeDEK error")
	}
	if _, err := provider.RewrapEnvelopeJSON(canceledCtx, nil, nil, vault, vault); err == nil {
		t.Fatal("expected canceled RewrapEnvelopeJSON error")
	}

	// Optional integration verification against a running Floci container if SNAP_TEST_FLOCI_URL is set.
	if flociURL := strings.TrimSpace(os.Getenv("SNAP_TEST_FLOCI_URL")); flociURL != "" {
		boot, err := provider.NewAWSKMSVault(provider.AWSKMSConfig{
			EndpointURL:     flociURL,
			Region:          "ap-southeast-3",
			KeyID:           "bootstrap",
			AccessKeyID:     "test",
			SecretAccessKey: "test",
		})
		if err != nil {
			t.Fatalf("Floci bootstrap client failed: %v", err)
		}
		liveKeyID, _, err := boot.CreateCustomerMasterKey(ctx, "", "snapd-floci-live-test")
		if err != nil {
			t.Fatalf("Floci CreateCustomerMasterKey failed: %v", err)
		}
		liveVault, err := boot.CloneForKey(liveKeyID)
		if err != nil {
			t.Fatalf("Floci CloneForKey failed: %v", err)
		}
		if h, err := liveVault.Health(ctx); err != nil || !h.Sealed {
			t.Fatalf("Floci live Health failed: %+v err=%v", h, err)
		}
	}
}

// TestKMSEscrowWrapper covers the escrow layer on a dedicated KMS key.
//
// Purpose: Escrow items wrapped under the escrow CMK open only with that key and the same scope; an envelope made
// by the runtime CMK, a different scope, or an unknown key is refused; configuration comes from AWS_* variables.
// Inputs: t.
// Outputs: None.
func TestKMSEscrowWrapper(t *testing.T) {
	fake, srv := newFakeFlociKMS("runtime-cmk")
	defer srv.Close()
	fake.mu.Lock()
	fake.keys["escrow-cmk"] = bytes.Repeat([]byte{0x5e}, 32)
	fake.aliases["alias/snapd-escrow"] = "escrow-cmk"
	fake.mu.Unlock()
	env := map[string]string{"SNAP_AWS_KMS_ENDPOINT": srv.URL, "AWS_REGION": "ap-southeast-3"}
	w, err := provider.NewKMSEscrowWrapperFromEnv(func(k string) string { return env[k] }, "alias/snapd-escrow")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	aad := []byte("snapd:escrow:v1|tenant=t1|cred=nobu|env=production|role=outbound_hmac|kv=kv-1")
	blob, err := w.Wrap(ctx, aad, []byte("age-ciphertext"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("age-ciphertext")) {
		t.Fatal("inner ciphertext stored in the clear")
	}
	got, err := w.Unwrap(ctx, aad, blob)
	if err != nil || string(got) != "age-ciphertext" {
		t.Fatalf("unwrap: %q %v", got, err)
	}
	if _, err := w.Unwrap(ctx, []byte("snapd:escrow:v1|tenant=t2"), blob); err == nil {
		t.Fatal("opened under another scope")
	}
	runtime, _ := provider.NewAWSKMSVault(provider.AWSKMSConfig{EndpointURL: srv.URL, KeyID: "runtime-cmk"})
	sealed, err := runtime.ProvisionHMAC(ctx, provider.ProvisionHMACRequest{KeyID: "k", SecretBytes: []byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9"), ScopeAAD: aad})
	if err != nil {
		t.Fatal(err)
	}
	runtimeBlob := sealed.EncryptedEnvelope
	if _, err := w.Unwrap(ctx, aad, runtimeBlob); err == nil {
		t.Fatal("escrow layer opened an envelope of the runtime key")
	}
	other, _ := provider.NewKMSEscrowWrapper(provider.AWSKMSConfig{EndpointURL: srv.URL, KeyID: "runtime-cmk"})
	if _, err := other.Unwrap(ctx, aad, blob); err == nil {
		t.Fatal("runtime key opened an escrow envelope")
	}
	missing, _ := provider.NewKMSEscrowWrapper(provider.AWSKMSConfig{EndpointURL: srv.URL, KeyID: "alias/missing"})
	if _, err := missing.Wrap(ctx, aad, []byte("x")); err == nil {
		t.Fatal("wrapped under an unknown key")
	}
	if _, err := provider.NewKMSEscrowWrapper(provider.AWSKMSConfig{KeyID: " "}); err == nil {
		t.Fatal("empty key id accepted")
	}
}

// TestKMSBundleSigner covers Ed25519 manifest signing inside KMS.
//
// Purpose: Signatures come from TrentService.Sign and verify with the key from GetPublicKey (fetched once);
// malformed signatures, non-Ed25519 keys and KMS errors are refused.
// Inputs: t.
// Outputs: None.
func TestKMSBundleSigner(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	mode := "ok"
	var publicCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Message string `json:"Message"`
		}
		_ = json.Unmarshal(body, &req)
		switch {
		case mode == "deny":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"AccessDeniedException"}`))
		case r.Header.Get("X-Amz-Target") == "TrentService.Sign":
			msg, _ := base64.StdEncoding.DecodeString(req.Message)
			sig := ed25519.Sign(priv, msg)
			if mode == "short" {
				sig = sig[:10]
			}
			_ = json.MarshalWrite(w, map[string]string{"Signature": base64.StdEncoding.EncodeToString(sig)})
		case r.Header.Get("X-Amz-Target") == "TrentService.GetPublicKey":
			publicCalls++
			der, _ := x509.MarshalPKIXPublicKey(pub)
			if mode == "rsa" {
				der, _ = x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
			}
			if mode == "garbage" {
				_ = json.MarshalWrite(w, map[string]string{"PublicKey": "!!"})
				return
			}
			_ = json.MarshalWrite(w, map[string]string{"PublicKey": base64.StdEncoding.EncodeToString(der)})
		}
	}))
	defer srv.Close()
	env := map[string]string{"SNAP_AWS_KMS_ENDPOINT": srv.URL}
	s, err := provider.NewKMSBundleSignerFromEnv(func(k string) string { return env[k] }, "alias/snapd-bundle-signing")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	sig, err := s.Sign(ctx, []byte("manifest"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Public(ctx)
	if err != nil || !ed25519.Verify(got, []byte("manifest"), sig) {
		t.Fatalf("public key does not verify the KMS signature: %v", err)
	}
	if _, err := s.Public(ctx); err != nil || publicCalls != 1 {
		t.Fatalf("public key not cached: %d calls", publicCalls)
	}
	for _, m := range []string{"short", "deny"} {
		mode = m
		if _, err := s.Sign(ctx, []byte("x")); err == nil {
			t.Errorf("%s signature accepted", m)
		}
	}
	for _, m := range []string{"rsa", "garbage", "deny"} {
		mode = m
		fresh, _ := provider.NewKMSBundleSigner(provider.AWSKMSConfig{EndpointURL: srv.URL, KeyID: "k"})
		if _, err := fresh.Public(ctx); err == nil {
			t.Errorf("%s public key accepted", m)
		}
	}
	if _, err := provider.NewKMSBundleSigner(provider.AWSKMSConfig{KeyID: ""}); err == nil {
		t.Fatal("empty key id accepted")
	}
}
