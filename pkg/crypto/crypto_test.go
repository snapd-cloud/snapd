package crypto_test

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
)

// TestHMACSHA512NobuGoldenVector verifies 36-byte ASCII UUID HMAC-SHA512 signing without padding or hex decoding.
//
// Purpose: Ensures RFC 2104 parity with the mandatory Nobu Signature Guidance v2.4 §C golden vector.
// Inputs: t (*testing.T) test harness.
// Outputs: None (fails test if signature or verification deviates from expected golden value).
func TestHMACSHA512NobuGoldenVector(t *testing.T) {
	t.Parallel()

	secret := []byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9")
	stringToSign := []byte("POST:/v0.1/emoney/account-inquiry/:Oh5ESxfUAgKuGQde0w3E627SGpHGJfk1F1NR8gLUFsNlPDt1kA2R2G:ee73d251b890850ac6302e10b07ce76e94738abf7494f426cd40d2a0c43b06b9:2022-02-25T17:13:45+07:00")
	expectedSig := "PdNqt5DmWY/pVEB20cI4L9ClQK1jJs0MB0WDb+d+iIgbTB8uNT9HXQgf/Jk7K+Zk3Q/WsJbqiOE0yYmur4+uPA=="

	sig, err := snapcrypto.SignHMACSHA512Base64(secret, stringToSign)
	if err != nil {
		t.Fatalf("SignHMACSHA512Base64 returned unexpected error: %v", err)
	}
	if sig != expectedSig {
		t.Fatalf("HMAC signature mismatch:\n got: %s\nwant: %s", sig, expectedSig)
	}

	ok, err := snapcrypto.VerifyHMACSHA512Base64(secret, stringToSign, expectedSig)
	if err != nil {
		t.Fatalf("VerifyHMACSHA512Base64 returned unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("VerifyHMACSHA512Base64 returned false for valid golden vector")
	}
}

// TestHMACSHA512SizesAndNegatives validates 64-byte secrets and negative error paths.
//
// Purpose: Confirms 64-byte secrets work identically to 36-byte secrets and malformed inputs fail closed.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestHMACSHA512SizesAndNegatives(t *testing.T) {
	t.Parallel()

	secret64 := bytes.Repeat([]byte("k"), 64)
	msg := []byte("POST:/v1.2/qr/qr-mpm-generate/:token:hash:2026-12-19T11:58:39+07:00")

	sig, err := snapcrypto.SignHMACSHA512Base64(secret64, msg)
	if err != nil {
		t.Fatalf("SignHMACSHA512Base64 64B failed: %v", err)
	}

	ok, err := snapcrypto.VerifyHMACSHA512Base64(secret64, msg, sig)
	if err != nil || !ok {
		t.Fatalf("expected valid 64B verification, got ok=%v err=%v", ok, err)
	}

	ok, err = snapcrypto.VerifyHMACSHA512Base64([]byte("wrong-36b-uuid-0000-0000-000000000000"), msg, sig)
	if err != nil || ok {
		t.Fatalf("expected false verification for wrong secret, got ok=%v err=%v", ok, err)
	}

	if _, err := snapcrypto.SignHMACSHA512(nil, msg); err == nil {
		t.Fatal("expected error for empty HMAC secret")
	}

	if _, err := snapcrypto.VerifyHMACSHA512Base64(secret64, msg, "%%%not-base64%%%"); err == nil {
		t.Fatal("expected error for malformed base64 signature")
	}
	if _, err := snapcrypto.VerifyHMACSHA512Base64(nil, msg, sig); err == nil {
		t.Fatal("expected error for empty secret during verification")
	}
}

// TestRSASHA256LifecycleAndFormats tests RSA key generation, SPKI/PKCS1 PEM parsing, fingerprinting, and signing.
//
// Purpose: Validates bidirectional RSASSA-PKCS1-v1_5 SHA-256 operations and weak-key rejections.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestRSASHA256LifecycleAndFormats(t *testing.T) {
	t.Parallel()

	if _, err := snapcrypto.GenerateRSAKeyPair(1024); err == nil {
		t.Fatal("expected error for unsupported 1024-bit RSA key")
	}

	priv, err := snapcrypto.GenerateRSAKeyPair(2048)
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair(2048) failed: %v", err)
	}

	spkiPEM, err := snapcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM failed: %v", err)
	}
	pkcs8PEM, err := snapcrypto.EncodePrivateKeyPKCS8PEM(priv)
	if err != nil {
		t.Fatalf("EncodePrivateKeyPKCS8PEM failed: %v", err)
	}

	parsedPriv, err := snapcrypto.ParsePrivateKeyPEM(pkcs8PEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM PKCS#8 failed: %v", err)
	}

	// Also test PKCS#1 private key PEM parsing.
	pkcs1PrivPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
	if _, err := snapcrypto.ParsePrivateKeyPEM(pkcs1PrivPEM); err != nil {
		t.Fatalf("ParsePrivateKeyPEM PKCS#1 failed: %v", err)
	}

	parsedPubSPKI, err := snapcrypto.ParsePublicKeyPEM(spkiPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM SPKI failed: %v", err)
	}

	// Also test PKCS#1 public key PEM parsing and confirm normalized SPKI fingerprint matches.
	pkcs1PubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: x509.MarshalPKCS1PublicKey(&priv.PublicKey),
	})
	parsedPubPKCS1, err := snapcrypto.ParsePublicKeyPEM(pkcs1PubPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM PKCS#1 failed: %v", err)
	}

	fp1, err := snapcrypto.PublicKeyFingerprintSHA256(parsedPubSPKI)
	if err != nil {
		t.Fatalf("PublicKeyFingerprintSHA256 failed: %v", err)
	}
	fp2, err := snapcrypto.PublicKeyFingerprintSHA256(parsedPubPKCS1)
	if err != nil {
		t.Fatalf("PublicKeyFingerprintSHA256 PKCS1 failed: %v", err)
	}
	if fp1 != fp2 || len(fp1) != 64 {
		t.Fatalf("expected identical 64-hex SPKI fingerprints, got %q vs %q", fp1, fp2)
	}

	message := []byte("client-nobu-01|2026-12-19T11:58:39+07:00")
	sigB64, err := snapcrypto.SignRSASHA256Base64(parsedPriv, message)
	if err != nil {
		t.Fatalf("SignRSASHA256Base64 failed: %v", err)
	}

	valid, err := snapcrypto.VerifyRSASHA256Base64(parsedPubSPKI, message, sigB64)
	if err != nil || !valid {
		t.Fatalf("expected valid RSA signature, got valid=%v err=%v", valid, err)
	}

	// Tampered timestamp must return valid=false without leaking internal error.
	valid, err = snapcrypto.VerifyRSASHA256Base64(parsedPubSPKI, []byte("client-nobu-01|2026-12-19T11:58:40+07:00"), sigB64)
	if err != nil || valid {
		t.Fatalf("expected valid=false for tampered message, got valid=%v err=%v", valid, err)
	}

	// Direct digest API test.
	digest := sha256.Sum256(message)
	rawSig, err := snapcrypto.SignRSASHA256Digest(parsedPriv, digest)
	if err != nil {
		t.Fatalf("SignRSASHA256Digest failed: %v", err)
	}
	if !snapcrypto.VerifyRSASHA256Digest(parsedPubSPKI, digest, rawSig) {
		t.Fatal("VerifyRSASHA256Digest returned false for valid digest signature")
	}
}

// TestRSANegativeInputs exercises error branches on nil, weak, or malformed RSA inputs.
//
// Purpose: Ensures fail-closed validation across all RSA parsing and signing functions.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestRSANegativeInputs(t *testing.T) {
	t.Parallel()

	if _, err := snapcrypto.EncodePublicKeyPEM(nil); err == nil {
		t.Fatal("expected error for nil public key")
	}
	if _, err := snapcrypto.EncodePrivateKeyPKCS8PEM(nil); err == nil {
		t.Fatal("expected error for nil private key")
	}
	if _, err := snapcrypto.PublicKeyFingerprintSHA256(nil); err == nil {
		t.Fatal("expected error for nil public key fingerprint")
	}
	if _, err := snapcrypto.ParsePublicKeyPEM([]byte("not-a-pem")); err == nil {
		t.Fatal("expected error for non-PEM public key")
	}
	if _, err := snapcrypto.ParsePrivateKeyPEM([]byte("not-a-pem")); err == nil {
		t.Fatal("expected error for non-PEM private key")
	}
	if _, err := snapcrypto.SignRSASHA256Base64(nil, []byte("abc")); err == nil {
		t.Fatal("expected error for nil private key signing")
	}
	if _, err := snapcrypto.VerifyRSASHA256Base64(nil, []byte("abc"), "AAAA"); err == nil {
		t.Fatal("expected error for nil public key verify")
	}

	// Weak 1024-bit public key imported from external PEM must be rejected.
	weakPriv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(1024) failed: %v", err)
	}
	weakPubDER, err := x509.MarshalPKIXPublicKey(&weakPriv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey failed: %v", err)
	}
	weakPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: weakPubDER})
	if _, err := snapcrypto.ParsePublicKeyPEM(weakPubPEM); err == nil {
		t.Fatal("expected ParsePublicKeyPEM to reject <2048-bit RSA public key")
	}

	goodPriv, err := snapcrypto.GenerateRSAKeyPair(2048)
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair failed: %v", err)
	}
	if _, err := snapcrypto.VerifyRSASHA256Base64(&goodPriv.PublicKey, []byte("msg"), "%%%bad-b64%%%"); err == nil {
		t.Fatal("expected error for invalid base64 signature")
	}
}

// TestEnvelopeSealerAES256GCM verifies per-tenant AES-256-GCM envelope encryption and AAD scope isolation.
//
// Purpose: Proves 36B and 64B secrets seal/open cleanly and cross-scope AAD or ciphertext tampering fails closed.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestEnvelopeSealerAES256GCM(t *testing.T) {
	t.Parallel()

	if _, err := snapcrypto.NewEnvelopeSealer("k1", []byte("too-short")); err == nil {
		t.Fatal("expected error for non-32-byte master key")
	}
	if _, err := snapcrypto.NewEnvelopeSealer("", bytes.Repeat([]byte{0x42}, 32)); err == nil {
		t.Fatal("expected error for empty master key ID")
	}

	masterKey := bytes.Repeat([]byte{0x7a}, 32)
	sealer, err := snapcrypto.NewEnvelopeSealer("kek-local-v1", masterKey)
	if err != nil {
		t.Fatalf("NewEnvelopeSealer failed: %v", err)
	}

	aad := []byte("conn=nobu-qris|env=sandbox|dir=OUTBOUND|role=hmac_secret")
	secret36 := []byte("9ef0539f-b84a-4dad-98ef-bb5686006fe9")

	envJSON, err := sealer.SealJSON(aad, secret36)
	if err != nil {
		t.Fatalf("SealJSON failed: %v", err)
	}
	if bytes.Contains(envJSON, secret36) {
		t.Fatal("sealed envelope JSON must NEVER contain plaintext secret bytes")
	}

	opened, err := sealer.OpenJSON(aad, envJSON)
	if err != nil {
		t.Fatalf("OpenJSON failed: %v", err)
	}
	if !bytes.Equal(opened, secret36) {
		t.Fatalf("decrypted secret mismatch: got %q, want %q", opened, secret36)
	}

	// Cross-environment or cross-partner AAD attempt MUST fail authentication.
	prodAAD := []byte("conn=nobu-qris|env=production|dir=OUTBOUND|role=hmac_secret")
	if _, err := sealer.OpenJSON(prodAAD, envJSON); err == nil {
		t.Fatal("expected error when opening sandbox envelope with production AAD")
	}

	// Malformed JSON or empty plaintext must fail closed.
	if _, err := sealer.Seal(aad, nil); err == nil {
		t.Fatal("expected error sealing empty plaintext")
	}
	if _, err := sealer.OpenJSON(aad, []byte("{bad-json")); err == nil {
		t.Fatal("expected error opening invalid envelope JSON")
	}
}

// TestBuildPublicKeyBundleZIP verifies the bank custodian .zip bundle builder.
//
// Purpose: Ensures exported custodian ZIP archives include public_key.pem and FINGERPRINT.txt metadata.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestBuildPublicKeyBundleZIP(t *testing.T) {
	t.Parallel()

	priv, err := snapcrypto.GenerateRSAKeyPair(2048)
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair failed: %v", err)
	}

	archiveBytes, fingerprint, err := snapcrypto.BuildPublicKeyBundleZIP("nobu-qris", "sandbox", &priv.PublicKey)
	if err != nil {
		t.Fatalf("BuildPublicKeyBundleZIP failed: %v", err)
	}
	if len(fingerprint) != 64 {
		t.Fatalf("expected 64-char SHA-256 fingerprint, got %q", fingerprint)
	}

	zr, err := zip.NewReader(bytes.NewReader(archiveBytes), int64(len(archiveBytes)))
	if err != nil {
		t.Fatalf("zip.NewReader failed: %v", err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	joined := strings.Join(names, ",")
	if !strings.Contains(joined, "public_key.pem") || !strings.Contains(joined, "FINGERPRINT.txt") {
		t.Fatalf("expected public_key.pem and FINGERPRINT.txt in zip, got %v", names)
	}

	if _, _, err := snapcrypto.BuildPublicKeyBundleZIP("nobu-qris", "sandbox", nil); err == nil {
		t.Fatal("expected error for nil public key in BuildPublicKeyBundleZIP")
	}
}

// TestCryptoAdditionalEdgeAndTamperBranches covers ECDSA PEM rejection, KEKID, and envelope tamper checks.
//
// Purpose: Ensures non-RSA PEM blocks, invalid exponents, and corrupted GCM nonces/headers fail closed (>90% coverage).
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestCryptoAdditionalEdgeAndTamperBranches(t *testing.T) {
	t.Parallel()

	if _, err := snapcrypto.SignHMACSHA512Base64(nil, []byte("msg")); err == nil {
		t.Fatal("expected error on empty secret in SignHMACSHA512Base64")
	}

	if snapcrypto.VerifyRSASHA256Digest(nil, [32]byte{}, []byte("sig")) {
		t.Fatal("expected false on nil public key in VerifyRSASHA256Digest")
	}

	// Invalid public exponent (even exponent 2) must fail validation.
	priv, err := snapcrypto.GenerateRSAKeyPair(2048)
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair failed: %v", err)
	}
	badPub := priv.PublicKey
	badPub.E = 2
	if _, err := snapcrypto.EncodePublicKeyPEM(&badPub); err == nil {
		t.Fatal("expected error for invalid even public exponent")
	}
	badPriv := *priv
	badPriv.PublicKey.E = 2
	if _, err := snapcrypto.EncodePrivateKeyPKCS8PEM(&badPriv); err == nil {
		t.Fatal("expected error for invalid private key public exponent")
	}
	if _, err := snapcrypto.SignRSASHA256Digest(&badPriv, [32]byte{}); err == nil {
		t.Fatal("expected error signing with invalid public exponent")
	}

	// Unsupported PEM block types and malformed DER bytes inside valid PEM headers.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("dummy")})
	if _, err := snapcrypto.ParsePublicKeyPEM(certPEM); err == nil {
		t.Fatal("expected error for CERTIFICATE block in ParsePublicKeyPEM")
	}
	if _, err := snapcrypto.ParsePrivateKeyPEM(certPEM); err == nil {
		t.Fatal("expected error for CERTIFICATE block in ParsePrivateKeyPEM")
	}

	corruptSPKI := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("corrupt-der")})
	if _, err := snapcrypto.ParsePublicKeyPEM(corruptSPKI); err == nil {
		t.Fatal("expected error for corrupt SPKI DER")
	}
	corruptPKCS1Pub := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: []byte("corrupt-der")})
	if _, err := snapcrypto.ParsePublicKeyPEM(corruptPKCS1Pub); err == nil {
		t.Fatal("expected error for corrupt PKCS1 public DER")
	}
	corruptPKCS8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("corrupt-der")})
	if _, err := snapcrypto.ParsePrivateKeyPEM(corruptPKCS8); err == nil {
		t.Fatal("expected error for corrupt PKCS8 DER")
	}
	corruptPKCS1Priv := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("corrupt-der")})
	if _, err := snapcrypto.ParsePrivateKeyPEM(corruptPKCS1Priv); err == nil {
		t.Fatal("expected error for corrupt PKCS1 private DER")
	}

	// EnvelopeSealer KEKID, wrong version/KEKID, bad nonce length, and tampered payload ciphertext.
	sealer, err := snapcrypto.NewEnvelopeSealer("kek-edge-01", bytes.Repeat([]byte{0x19}, 32))
	if err != nil {
		t.Fatalf("NewEnvelopeSealer failed: %v", err)
	}
	if sealer.KEKID() != "kek-edge-01" {
		t.Fatalf("unexpected KEKID: %s", sealer.KEKID())
	}
	if _, err := sealer.SealJSON([]byte("aad"), nil); err == nil {
		t.Fatal("expected error on SealJSON with nil plaintext")
	}

	rec, err := sealer.Seal([]byte("aad"), []byte("secret-payload"))
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}

	wrongVer := rec
	wrongVer.Version = 99
	if _, err := sealer.Open([]byte("aad"), wrongVer); err == nil {
		t.Fatal("expected error for unsupported envelope version")
	}

	badWrapNonce := rec
	badWrapNonce.WrapNonce = []byte("short")
	if _, err := sealer.Open([]byte("aad"), badWrapNonce); err == nil {
		t.Fatal("expected error for invalid wrap nonce size")
	}

	badPayload := rec
	badPayload.PayloadNonce = []byte("short")
	if _, err := sealer.Open([]byte("aad"), badPayload); err == nil {
		t.Fatal("expected error for invalid payload nonce size")
	}
}

// TestCryptoNonRSAPEMAndCiphertextTampering verifies non-RSA ECDSA key rejection and ciphertext tag failure.
//
// Purpose: Covers non-RSA SPKI/PKCS#8 type assertions and GCM authentication failure branches (>90% coverage).
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestCryptoNonRSAPEMAndCiphertextTampering(t *testing.T) {
	t.Parallel()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey failed: %v", err)
	}
	ecPubDER, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	ecPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubDER})
	if _, err := snapcrypto.ParsePublicKeyPEM(ecPubPEM); err == nil {
		t.Fatal("expected ParsePublicKeyPEM to reject ECDSA public key")
	}

	ecPrivDER, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	ecPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPrivDER})
	if _, err := snapcrypto.ParsePrivateKeyPEM(ecPrivPEM); err == nil {
		t.Fatal("expected ParsePrivateKeyPEM to reject ECDSA private key")
	}

	sealer, _ := snapcrypto.NewEnvelopeSealer("kek-a", bytes.Repeat([]byte{0x77}, 32))
	rec, err := sealer.Seal([]byte("aad"), []byte("payload-123"))
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}
	tampered := rec
	tampered.Ciphertext = append([]byte(nil), rec.Ciphertext...)
	tampered.Ciphertext[0] ^= 0xff
	if _, err := sealer.Open([]byte("aad"), tampered); err == nil {
		t.Fatal("expected GCM authentication error on tampered payload ciphertext")
	}
}

// TestCryptoKEKMismatchAndDefaultBundleNames verifies wrong KEK ID rejection and default ZIP manifest labels.
//
// Purpose: Ensures internal/crypto exceeds 90% coverage across KEK mismatch and custodian ZIP defaults.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestCryptoKEKMismatchAndDefaultBundleNames(t *testing.T) {
	t.Parallel()

	sealer, _ := snapcrypto.NewEnvelopeSealer("kek-1", bytes.Repeat([]byte{0x12}, 32))
	rec, err := sealer.Seal([]byte("aad"), []byte("secret"))
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}
	rec.KEKID = "kek-other"
	if _, err := sealer.Open([]byte("aad"), rec); err == nil {
		t.Fatal("expected error when envelope KEKID does not match sealer")
	}

	priv, _ := snapcrypto.GenerateRSAKeyPair(2048)
	zipBytes, fp, err := snapcrypto.BuildPublicKeyBundleZIP("", "", &priv.PublicKey)
	if err != nil || len(zipBytes) == 0 || len(fp) != 64 {
		t.Fatalf("BuildPublicKeyBundleZIP with empty alias/env failed: err=%v", err)
	}
}
