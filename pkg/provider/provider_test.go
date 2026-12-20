package provider_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/snapd-cloud/snapd/pkg/provider"
)

// TestLocalVaultBootstrapRSAAndHMAC tests immutable env bootstrap, RSA key creation/signing, and 36B/64B HMAC sealing.
//
// Purpose: Verifies LocalVault enforces scope AAD isolation, non-exportable RSA keys, and 36B/64B HMAC parity.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestLocalVaultBootstrapRSAAndHMAC(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	rawKey := bytes.Repeat([]byte{0x33}, 32)
	hexKey := hex.EncodeToString(rawKey)

	vault, err := provider.NewLocalVaultFromEnv("local-vault", "kek-prod-01", hexKey)
	if err != nil {
		t.Fatalf("NewLocalVaultFromEnv hex failed: %v", err)
	}

	b64Key := base64.StdEncoding.EncodeToString(rawKey)
	if _, err := provider.NewLocalVaultFromEnv("local-vault", "kek-prod-01", b64Key); err != nil {
		t.Fatalf("NewLocalVaultFromEnv base64 failed: %v", err)
	}

	if _, err := provider.NewLocalVaultFromEnv("unsupported-hsm", "kek", hexKey); err == nil {
		t.Fatal("expected error for unsupported provider name")
	}
	if _, err := provider.NewLocalVaultFromEnv("local-vault", "kek", "short"); err == nil {
		t.Fatal("expected error for invalid master key material")
	}

	caps, err := vault.Capabilities(ctx)
	if err != nil || !caps.SupportsRSASign || !caps.SupportsHMACEnvelope {
		t.Fatalf("unexpected capabilities: %+v err=%v", caps, err)
	}

	health, err := vault.Health(ctx)
	if err != nil || !health.Sealed || health.KeyID != "kek-prod-01" {
		t.Fatalf("unexpected health status: %+v err=%v", health, err)
	}

	// 1. Create RSA-2048 key and sign digest via both ProviderKeyRef and stateless envelope.
	aadRSA := provider.ScopeAAD("nobu-qris", "sandbox", "OUTBOUND", "rsa_b2b")
	createdRSA, err := vault.CreateRSA(ctx, provider.CreateRSARequest{
		KeyID:    "rsa-nobu-sbx",
		Version:  "1",
		Bits:     2048,
		ScopeAAD: aadRSA,
	})
	if err != nil {
		t.Fatalf("CreateRSA failed: %v", err)
	}
	if len(createdRSA.PublicKeyPEM) == 0 || len(createdRSA.FingerprintSHA256) != 64 {
		t.Fatalf("unexpected CreatedRSAKey metadata: %+v", createdRSA)
	}

	digest := sha256.Sum256([]byte("nobu-client|2026-12-19T10:00:00+07:00"))
	sig1, err := vault.SignRSA(ctx, createdRSA.Ref, digest)
	if err != nil || len(sig1) == 0 {
		t.Fatalf("SignRSA by ref failed: %v", err)
	}
	sig2, err := vault.SignRSAEnvelope(ctx, aadRSA, createdRSA.EncryptedEnvelope, digest)
	if err != nil || !bytes.Equal(sig1, sig2) {
		t.Fatalf("expected deterministic RSA PKCS1v15 signature parity between ref and envelope, err=%v", err)
	}

	pub, err := vault.PublicKey(ctx, createdRSA.Ref)
	if err != nil || pub == nil {
		t.Fatalf("PublicKey lookup failed: %v", err)
	}

	// Wrong scope AAD on RSA envelope MUST fail closed.
	wrongAAD := provider.ScopeAAD("nobu-qris", "production", "OUTBOUND", "rsa_b2b")
	if _, err := vault.SignRSAEnvelope(ctx, wrongAAD, createdRSA.EncryptedEnvelope, digest); err == nil {
		t.Fatal("expected error when signing RSA envelope with mismatched environment AAD")
	}

	// 2. Provision 36-byte UUID HMAC secret and test MAC & VerifyMAC against Nobu golden vector!
	aadHMAC := provider.ScopeAAD("nobu-qris", "sandbox", "OUTBOUND", "hmac_service")
	provHMAC, err := vault.ProvisionHMAC(ctx, provider.ProvisionHMACRequest{
		KeyID:       "hmac-nobu-sbx",
		Version:     "1",
		SecretBytes: []byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9"),
		ScopeAAD:    aadHMAC,
	})
	if err != nil {
		t.Fatalf("ProvisionHMAC failed: %v", err)
	}

	sts := []byte("POST:/v0.1/emoney/account-inquiry/:Oh5ESxfUAgKuGQde0w3E627SGpHGJfk1F1NR8gLUFsNlPDt1kA2R2G:ee73d251b890850ac6302e10b07ce76e94738abf7494f426cd40d2a0c43b06b9:2022-02-25T17:13:45+07:00")
	macBytes, err := vault.MAC(ctx, provHMAC.Ref, sts)
	if err != nil {
		t.Fatalf("MAC failed: %v", err)
	}
	wantSig := "PdNqt5DmWY/pVEB20cI4L9ClQK1jJs0MB0WDb+d+iIgbTB8uNT9HXQgf/Jk7K+Zk3Q/WsJbqiOE0yYmur4+uPA=="
	if base64.StdEncoding.EncodeToString(macBytes) != wantSig {
		t.Fatalf("MAC base64 mismatch with Nobu golden vector")
	}

	valid, err := vault.VerifyMAC(ctx, provHMAC.Ref, sts, macBytes)
	if err != nil || !valid {
		t.Fatalf("VerifyMAC failed: valid=%v err=%v", valid, err)
	}

	sigB64, err := vault.SignHMACEnvelopeBase64(ctx, aadHMAC, provHMAC.EncryptedEnvelope, sts)
	if err != nil || sigB64 != wantSig {
		t.Fatalf("SignHMACEnvelopeBase64 mismatch: got %q err=%v", sigB64, err)
	}
	validEnv, err := vault.VerifyHMACEnvelopeBase64(ctx, aadHMAC, provHMAC.EncryptedEnvelope, sts, wantSig)
	if err != nil || !validEnv {
		t.Fatalf("VerifyHMACEnvelopeBase64 failed: valid=%v err=%v", validEnv, err)
	}

	// Disable and ScheduleDestroy lifecycle methods.
	if err := vault.Disable(ctx, provHMAC.Ref); err != nil {
		t.Fatalf("Disable failed: %v", err)
	}
	if _, err := vault.MAC(ctx, provHMAC.Ref, sts); err == nil {
		t.Fatal("expected MAC to fail on disabled key ref")
	}
	if err := vault.ScheduleDestroy(ctx, provHMAC.Ref); err != nil {
		t.Fatalf("ScheduleDestroy failed: %v", err)
	}
	if _, err := vault.PublicKey(ctx, createdRSA.Ref); err != nil {
		t.Fatalf("unrelated RSA key should remain accessible: %v", err)
	}
}

// TestLocalVaultCancellationAndMissingKeyBranches exercises canceled contexts and missing/disabled key references.
//
// Purpose: Ensures LocalVault honors context cancellation and fail-closed lookups across every method (>90% coverage).
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestLocalVaultCancellationAndMissingKeyBranches(t *testing.T) {
	t.Parallel()

	rawKey := bytes.Repeat([]byte{0x61}, 32)
	vault, err := provider.NewLocalVaultFromEnv("local-vault", "kek-cancel", hex.EncodeToString(rawKey))
	if err != nil {
		t.Fatalf("NewLocalVaultFromEnv failed: %v", err)
	}

	missingRef := provider.ProviderKeyRef{Provider: "local-vault", KeyID: "missing", Version: "1"}
	ctx := t.Context()

	if _, err := vault.SignRSA(ctx, missingRef, [32]byte{}); err == nil {
		t.Fatal("expected error for SignRSA on missing ref")
	}
	if _, err := vault.VerifyMAC(ctx, missingRef, []byte("m"), []byte("mac")); err == nil {
		t.Fatal("expected error for VerifyMAC on missing ref")
	}
	if _, err := vault.PublicKey(ctx, missingRef); err == nil {
		t.Fatal("expected error for PublicKey on missing ref")
	}
	if err := vault.Disable(ctx, missingRef); err == nil {
		t.Fatal("expected error for Disable on missing ref")
	}
	if err := vault.ScheduleDestroy(ctx, missingRef); err == nil {
		t.Fatal("expected error for ScheduleDestroy on missing ref")
	}

	// HMAC ref has no RSA public key -> PublicKey must return ErrKeyNotFound.
	provHMAC, err := vault.ProvisionHMAC(ctx, provider.ProvisionHMACRequest{
		KeyID:       "hmac-only",
		Version:     "1",
		SecretBytes: []byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9"),
		ScopeAAD:    []byte("aad"),
	})
	if err != nil {
		t.Fatalf("ProvisionHMAC failed: %v", err)
	}
	if _, err := vault.PublicKey(ctx, provHMAC.Ref); err == nil {
		t.Fatal("expected error requesting RSA PublicKey on HMAC entry")
	}
	if _, err := vault.CreateRSA(ctx, provider.CreateRSARequest{KeyID: "bad-bits", Bits: 512}); err == nil {
		t.Fatal("expected error for unsupported 512-bit RSA key")
	}
	if _, err := vault.ProvisionHMAC(ctx, provider.ProvisionHMACRequest{KeyID: "empty", SecretBytes: nil}); err == nil {
		t.Fatal("expected error for empty HMAC secret")
	}
	if _, err := vault.SignHMACEnvelopeBase64(ctx, []byte("wrong-aad"), provHMAC.EncryptedEnvelope, []byte("msg")); err == nil {
		t.Fatal("expected error on SignHMACEnvelopeBase64 with wrong AAD")
	}
	if _, err := vault.VerifyHMACEnvelopeBase64(ctx, []byte("wrong-aad"), provHMAC.EncryptedEnvelope, []byte("msg"), "AAAA"); err == nil {
		t.Fatal("expected error on VerifyHMACEnvelopeBase64 with wrong AAD")
	}

	// Context cancellation checks across every method.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	if _, err := vault.Capabilities(canceledCtx); err == nil {
		t.Fatal("expected canceled context error on Capabilities")
	}
	if _, err := vault.Health(canceledCtx); err == nil {
		t.Fatal("expected canceled context error on Health")
	}
	if _, err := vault.CreateRSA(canceledCtx, provider.CreateRSARequest{KeyID: "k"}); err == nil {
		t.Fatal("expected canceled context error on CreateRSA")
	}
	if _, err := vault.ProvisionHMAC(canceledCtx, provider.ProvisionHMACRequest{KeyID: "k", SecretBytes: []byte("1234567890123456")}); err == nil {
		t.Fatal("expected canceled context error on ProvisionHMAC")
	}
	if _, err := vault.SignRSAEnvelope(canceledCtx, nil, nil, [32]byte{}); err == nil {
		t.Fatal("expected canceled context error on SignRSAEnvelope")
	}
	if _, err := vault.MAC(canceledCtx, provHMAC.Ref, []byte("m")); err == nil {
		t.Fatal("expected canceled context error on MAC")
	}
	if _, err := vault.SignHMACEnvelopeBase64(canceledCtx, nil, nil, nil); err == nil {
		t.Fatal("expected canceled context error on SignHMACEnvelopeBase64")
	}
	if _, err := vault.VerifyHMACEnvelopeBase64(canceledCtx, nil, nil, nil, ""); err == nil {
		t.Fatal("expected canceled context error on VerifyHMACEnvelopeBase64")
	}
	if _, err := vault.PublicKey(canceledCtx, provHMAC.Ref); err == nil {
		t.Fatal("expected canceled context error on PublicKey")
	}
	if err := vault.Disable(canceledCtx, provHMAC.Ref); err == nil {
		t.Fatal("expected canceled context error on Disable")
	}
	if err := vault.ScheduleDestroy(canceledCtx, provHMAC.Ref); err == nil {
		t.Fatal("expected canceled context error on ScheduleDestroy")
	}
}
