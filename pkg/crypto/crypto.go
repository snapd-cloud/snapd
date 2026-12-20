package crypto

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

const (
	// AES256KeySize is the required byte length for AES-256 master and data encryption keys.
	AES256KeySize = 32
	// MinRSABits is the minimum permitted RSA modulus size for SNAP BI interoperability.
	MinRSABits = 2048
	// EnvelopeVersionLocalKEK identifies EnvelopeRecord DEKs wrapped via local AES-256-GCM KEK.
	EnvelopeVersionLocalKEK = 1
	// EnvelopeVersionAWSKMS identifies EnvelopeRecord DEKs wrapped via AWS KMS / Floci TrentService.Encrypt.
	EnvelopeVersionAWSKMS = 2
)

var (
	// ErrEmptySecret indicates a missing HMAC shared secret.
	ErrEmptySecret = errors.New("crypto: hmac secret must not be empty")
	// ErrInvalidSignatureEncoding indicates malformed Base64 signature bytes.
	ErrInvalidSignatureEncoding = errors.New("crypto: signature is not valid base64")
	// ErrInvalidRSAKey indicates a nil, weak, or unsupported RSA key.
	ErrInvalidRSAKey = errors.New("crypto: invalid or unsupported rsa key")
	// ErrInvalidMasterKey indicates an invalid KMS envelope master key.
	ErrInvalidMasterKey = errors.New("crypto: master key must have non-empty id and 32-byte key")
	// ErrEnvelopeAuthentication indicates envelope decryption or AAD scope verification failed.
	ErrEnvelopeAuthentication = errors.New("crypto: envelope authentication failed")
)

var allowedRSABitSizes = []int{2048, 3072, 4096}

// SignHMACSHA512 computes a raw RFC 2104 HMAC-SHA512 MAC over message using the exact raw secret bytes.
//
// Purpose: Produces HMAC-SHA512 digests without zero-padding, hashing, or hex-decoding 36-byte UUID or 64-byte secrets.
// Inputs: secret (raw shared secret bytes, e.g. 36B ASCII UUID or 64B), message (canonical StringToSign UTF-8 bytes).
// Outputs: 64-byte raw MAC slice, or ErrEmptySecret if secret is empty.
func SignHMACSHA512(secret, message []byte) ([]byte, error) {
	if len(secret) == 0 {
		return nil, ErrEmptySecret
	}
	mac := hmac.New(sha512.New, secret)
	_, _ = mac.Write(message)
	return mac.Sum(nil), nil
}

// SignHMACSHA512Base64 computes an HMAC-SHA512 signature encoded in standard Base64 with padding.
//
// Purpose: Formats SNAP BI symmetric X-SIGNATURE headers from raw shared secret bytes and canonical StringToSign bytes.
// Inputs: secret (raw shared secret bytes), message (canonical StringToSign bytes).
// Outputs: Standard Base64-encoded signature string, or error if secret is empty.
func SignHMACSHA512Base64(secret, message []byte) (string, error) {
	raw, err := SignHMACSHA512(secret, message)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// VerifyHMACSHA512Base64 verifies a standard Base64-encoded HMAC-SHA512 signature in constant time.
//
// Purpose: Authenticates inbound SNAP BI callback/service X-SIGNATURE headers without timing side channels.
// Inputs: secret (raw shared secret bytes), message (canonical StringToSign bytes), signatureBase64 (Base64 X-SIGNATURE).
// Outputs: (true, nil) if valid, (false, nil) on MAC mismatch, or error on empty secret / malformed Base64.
func VerifyHMACSHA512Base64(secret, message []byte, signatureBase64 string) (bool, error) {
	expected, err := SignHMACSHA512(secret, message)
	if err != nil {
		return false, err
	}
	provided, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureBase64))
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrInvalidSignatureEncoding, err)
	}
	return hmac.Equal(expected, provided), nil
}

// GenerateRSAKeyPair generates a cryptographically random RSA private key of an approved SNAP BI modulus size.
//
// Purpose: Creates non-exportable-ready RSA-2048, RSA-3072, or RSA-4096 signing keys for outbound SNAP B2B handshakes.
// Inputs: bits (modulus size in bits; must be 2048, 3072, or 4096).
// Outputs: *rsa.PrivateKey on success, or ErrInvalidRSAKey if bits is unsupported.
func GenerateRSAKeyPair(bits int) (*rsa.PrivateKey, error) {
	return generateRSA(bits, rsa.GenerateKey)
}

// Purpose: Enforce allowed sizes before invoking RSA generation.
// Inputs: Requested bits and key generator.
// Outputs: Key or wrapped generator error.
func generateRSA(bits int, generate func(io.Reader, int) (*rsa.PrivateKey, error)) (*rsa.PrivateKey, error) {
	if !slices.Contains(allowedRSABitSizes, bits) {
		return nil, fmt.Errorf("%w: bit size %d not in %v", ErrInvalidRSAKey, bits, allowedRSABitSizes)
	}
	priv, err := generate(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("crypto: generate rsa key: %w", err)
	}
	return priv, nil
}

// validateRSAPublicKey enforces minimum modulus bit length and valid odd public exponent rules.
//
// Purpose: Guards against weak or malformed peer RSA public keys during onboarding and runtime verification.
// Inputs: pub (*rsa.PublicKey to inspect).
// Outputs: nil if valid, or ErrInvalidRSAKey if nil, < 2048 bits, or invalid exponent.
func validateRSAPublicKey(pub *rsa.PublicKey) error {
	if pub == nil || pub.N == nil {
		return ErrInvalidRSAKey
	}
	if pub.N.BitLen() < MinRSABits {
		return fmt.Errorf("%w: modulus %d bits < %d minimum", ErrInvalidRSAKey, pub.N.BitLen(), MinRSABits)
	}
	if pub.E < 3 || pub.E%2 == 0 {
		return fmt.Errorf("%w: invalid public exponent %d", ErrInvalidRSAKey, pub.E)
	}
	return nil
}

// EncodePublicKeyPEM serializes an RSA public key into normalized PKIX/SPKI PEM ("PUBLIC KEY") format.
//
// Purpose: Produces standard PEM output ready for bank partner custodian exchange.
// Inputs: pub (*rsa.PublicKey with >= 2048-bit modulus).
// Outputs: PEM-encoded []byte, or ErrInvalidRSAKey if pub is invalid.
func EncodePublicKeyPEM(pub *rsa.PublicKey) ([]byte, error) {
	der, err := marshalSPKI(pub, x509.MarshalPKIXPublicKey)
	if err != nil {
		return nil, err
	}
	return publicPEM(der), nil
}

// Purpose: Validate and encode a public key once for PEM and fingerprints.
// Inputs: RSA key and SPKI encoder.
// Outputs: DER bytes or error.
func marshalSPKI(pub *rsa.PublicKey, encode func(any) ([]byte, error)) ([]byte, error) {
	if err := validateRSAPublicKey(pub); err != nil {
		return nil, err
	}
	der, err := encode(pub)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal spki public key: %w", err)
	}
	return der, nil
}

// Purpose: Format validated SPKI for bank exchange.
// Inputs: SPKI DER bytes.
// Outputs: PEM public key.
func publicPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	})
}

// EncodePrivateKeyPKCS8PEM serializes an RSA private key into PKCS#8 PEM format for internal KMS envelope sealing.
//
// Purpose: Encodes generated RSA private keys solely for immediate wrapping inside the local vault envelope sealer.
// Inputs: priv (*rsa.PrivateKey with >= 2048-bit modulus).
// Outputs: PKCS#8 PEM-encoded []byte, or ErrInvalidRSAKey if priv is nil or weak.
func EncodePrivateKeyPKCS8PEM(priv *rsa.PrivateKey) ([]byte, error) {
	return marshalPrivate(priv, x509.MarshalPKCS8PrivateKey)
}

// Purpose: Encode a validated RSA private key as a PKCS8 PEM block.
// Inputs: RSA key and DER encoder.
// Outputs: PEM bytes or validation or encoding error.
func marshalPrivate(priv *rsa.PrivateKey, marshal func(any) ([]byte, error)) ([]byte, error) {
	if priv == nil {
		return nil, ErrInvalidRSAKey
	}
	if err := validateRSAPublicKey(&priv.PublicKey); err != nil {
		return nil, err
	}
	der, err := marshal(priv)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal pkcs8 private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

// ParsePublicKeyPEM parses either an SPKI ("PUBLIC KEY") or PKCS#1 ("RSA PUBLIC KEY") PEM-encoded RSA public key.
//
// Purpose: Imports bank partner RSA public keys across both common PEM formats while rejecting weak keys.
// Inputs: pemBytes (PEM-encoded public key bytes).
// Outputs: Validated *rsa.PublicKey, or ErrInvalidRSAKey on malformed PEM, non-RSA key, or < 2048-bit modulus.
func ParsePublicKeyPEM(pemBytes []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("%w: no pem block found", ErrInvalidRSAKey)
	}

	var rsaPub *rsa.PublicKey
	switch block.Type {
	case "PUBLIC KEY":
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse spki: %w", ErrInvalidRSAKey, err)
		}
		var ok bool
		rsaPub, ok = parsed.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: spki key is not rsa", ErrInvalidRSAKey)
		}
	case "RSA PUBLIC KEY":
		parsed, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse pkcs1 public key: %w", ErrInvalidRSAKey, err)
		}
		rsaPub = parsed
	default:
		return nil, fmt.Errorf("%w: unsupported public pem block %q", ErrInvalidRSAKey, block.Type)
	}

	if err := validateRSAPublicKey(rsaPub); err != nil {
		return nil, err
	}
	return rsaPub, nil
}

// ParsePrivateKeyPEM parses a PKCS#8 ("PRIVATE KEY") or PKCS#1 ("RSA PRIVATE KEY") PEM-encoded RSA private key.
//
// Purpose: Restores sealed RSA private keys inside the KMS envelope vault provider during signing operations.
// Inputs: pemBytes (PEM-encoded RSA private key bytes).
// Outputs: Validated *rsa.PrivateKey, or ErrInvalidRSAKey on malformed or weak key material.
func ParsePrivateKeyPEM(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("%w: no private pem block found", ErrInvalidRSAKey)
	}

	var rsaPriv *rsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse pkcs8: %w", ErrInvalidRSAKey, err)
		}
		var ok bool
		rsaPriv, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: pkcs8 key is not rsa", ErrInvalidRSAKey)
		}
	case "RSA PRIVATE KEY":
		parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse pkcs1 private key: %w", ErrInvalidRSAKey, err)
		}
		rsaPriv = parsed
	default:
		return nil, fmt.Errorf("%w: unsupported private pem block %q", ErrInvalidRSAKey, block.Type)
	}

	if err := validateRSAPublicKey(&rsaPriv.PublicKey); err != nil {
		return nil, err
	}
	return rsaPriv, nil
}

// PublicKeyFingerprintSHA256 computes the normalized lowercase hex SHA-256 fingerprint of an RSA key's DER SPKI form.
//
// Purpose: Produces an unambiguous 64-character hex fingerprint identical regardless of original PKCS#1 vs SPKI PEM encoding.
// Inputs: pub (*rsa.PublicKey).
// Outputs: 64-character lowercase hex SHA-256 string, or ErrInvalidRSAKey if pub is invalid.
func PublicKeyFingerprintSHA256(pub *rsa.PublicKey) (string, error) {
	der, err := marshalSPKI(pub, x509.MarshalPKIXPublicKey)
	if err != nil {
		return "", err
	}
	return fingerprintDER(der), nil
}

// Purpose: Compute the stable SPKI fingerprint.
// Inputs: Validated public DER bytes.
// Outputs: Lowercase SHA256 hex.
func fingerprintDER(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// SignRSASHA256Digest signs a precomputed 32-byte SHA-256 digest using RSASSA-PKCS1-v1_5.
//
// Purpose: Executes the provider-level RSA signing contract over an already-hashed SHA-256 digest without double hashing.
// Inputs: priv (*rsa.PrivateKey), digest ([32]byte SHA-256 digest of canonical StringToSign).
// Outputs: Raw PKCS#1 v1.5 signature bytes, or ErrInvalidRSAKey if priv is invalid.
func SignRSASHA256Digest(priv *rsa.PrivateKey, digest [32]byte) ([]byte, error) {
	return signDigest(priv, digest, rsa.SignPKCS1v15)
}

// Purpose: Validate signing keys and report RSA signing failures.
// Inputs: Key, digest and standard RSA signing operation.
// Outputs: Signature or error.
func signDigest(priv *rsa.PrivateKey, digest [32]byte, sign func(io.Reader, *rsa.PrivateKey, crypto.Hash, []byte) ([]byte, error)) ([]byte, error) {
	if priv == nil {
		return nil, ErrInvalidRSAKey
	}
	if err := validateRSAPublicKey(&priv.PublicKey); err != nil {
		return nil, err
	}
	sig, err := sign(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return nil, fmt.Errorf("crypto: sign rsa pkcs1v15: %w", err)
	}
	return sig, nil
}

// SignRSASHA256Base64 hashes message once with SHA-256 and signs it with RSASSA-PKCS1-v1_5 in standard Base64.
//
// Purpose: Generates SNAP BI B2B Access Token and Asymmetric Service X-SIGNATURE values.
// Inputs: priv (*rsa.PrivateKey), message (canonical StringToSign UTF-8 bytes).
// Outputs: Standard Base64-encoded RSA signature string, or error if priv is invalid.
func SignRSASHA256Base64(priv *rsa.PrivateKey, message []byte) (string, error) {
	digest := sha256.Sum256(message)
	sig, err := SignRSASHA256Digest(priv, digest)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyRSASHA256Digest verifies a raw RSASSA-PKCS1-v1_5 signature against a precomputed 32-byte SHA-256 digest.
//
// Purpose: Validates raw RSA signatures against prehashed SHA-256 digests in local memory without HSM calls.
// Inputs: pub (*rsa.PublicKey), digest ([32]byte SHA-256 digest), sig (raw signature bytes).
// Outputs: true if signature is cryptographically valid for pub and digest, false otherwise.
func VerifyRSASHA256Digest(pub *rsa.PublicKey, digest [32]byte, sig []byte) bool {
	if validateRSAPublicKey(pub) != nil {
		return false
	}
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil
}

// VerifyRSASHA256Base64 verifies a Base64-encoded RSASSA-PKCS1-v1_5 SHA-256 signature over message.
//
// Purpose: Verifies inbound SNAP BI B2B Access Token and asymmetric callback requests from bank partners.
// Inputs: pub (*rsa.PublicKey), message (canonical StringToSign UTF-8 bytes), signatureBase64 (Base64 X-SIGNATURE).
// Outputs: (true, nil) if valid, (false, nil) on cryptographic mismatch, or error on invalid public key / malformed Base64.
func VerifyRSASHA256Base64(pub *rsa.PublicKey, message []byte, signatureBase64 string) (bool, error) {
	if err := validateRSAPublicKey(pub); err != nil {
		return false, err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureBase64))
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrInvalidSignatureEncoding, err)
	}
	digest := sha256.Sum256(message)
	return VerifyRSASHA256Digest(pub, digest, sig), nil
}

// EnvelopeRecord represents a serialized AES-256-GCM envelope ciphertext with a KMS-wrapped Data Encryption Key.
type EnvelopeRecord struct {
	Version      int    `json:"version"`
	KEKID        string `json:"kekId"`
	WrappedDEK   []byte `json:"wrappedDek"`
	WrapNonce    []byte `json:"wrapNonce"`
	Ciphertext   []byte `json:"ciphertext"`
	PayloadNonce []byte `json:"payloadNonce"`
}

// EnvelopeSealer performs per-secret AES-256-GCM envelope encryption using a 32-byte Key Encryption Key (KEK).
type EnvelopeSealer struct {
	kekID string
	kek   []byte
}

// NewEnvelopeSealer constructs an EnvelopeSealer bound to an immutable 32-byte master key.
//
// Purpose: Initializes envelope encryption capable of sealing 36-byte UUID secrets, 64-byte secrets, and RSA keys.
// Inputs: kekID (non-empty master key identifier), masterKey (32-byte AES-256 key).
// Outputs: *EnvelopeSealer ready for concurrent Seal/Open operations, or ErrInvalidMasterKey if invalid.
func NewEnvelopeSealer(kekID string, masterKey []byte) (*EnvelopeSealer, error) {
	if strings.TrimSpace(kekID) == "" || len(masterKey) != AES256KeySize {
		return nil, ErrInvalidMasterKey
	}
	return &EnvelopeSealer{
		kekID: kekID,
		kek:   bytes.Clone(masterKey),
	}, nil
}

// KEKID returns the immutable master key identifier configured on the EnvelopeSealer.
//
// Purpose: Exposes read-only KMS key metadata for health checks without revealing key material.
// Inputs: None.
// Outputs: Master key identifier string.
func (s *EnvelopeSealer) KEKID() string {
	return s.kekID
}

// SealPayloadWithRandomDEK encrypts plaintext with a fresh random 32-byte AES-256-GCM DEK bound to aad.
//
// Purpose: Shared envelope payload encryption primitive used by both LocalVault and AWSKMSVault adapters.
// Inputs: aad (scope-binding Additional Authenticated Data), plaintext (non-empty secret bytes).
// Outputs: (32-byte DEK that caller must clear, ciphertext bytes, 12-byte payloadNonce, error).
func SealPayloadWithRandomDEK(aad, plaintext []byte) ([]byte, []byte, []byte, error) {
	return sealPayload(rand.Reader, aad, plaintext)
}

// Purpose: Use the same entropy source for the key and nonce.
// Inputs: Cryptographic entropy, authenticated data and nonempty plaintext.
// Outputs: Key, ciphertext, nonce or error.
func sealPayload(random io.Reader, aad, plaintext []byte) ([]byte, []byte, []byte, error) {
	if len(plaintext) == 0 {
		return nil, nil, nil, ErrEmptySecret
	}
	dek := make([]byte, AES256KeySize)
	if _, err := io.ReadFull(random, dek); err != nil {
		return nil, nil, nil, fmt.Errorf("crypto: generate dek: %w", err)
	}
	ciphertext, payloadNonce, err := sealGCM(random, dek, aad, plaintext)
	if err != nil {
		clear(dek)
		return nil, nil, nil, err
	}
	return dek, ciphertext, payloadNonce, nil
}

// OpenPayloadWithDEK decrypts and authenticates an envelope payload ciphertext using a 32-byte DEK and expected aad.
//
// Purpose: Shared envelope payload decryption primitive enforcing scope AAD integrity across all KMS adapters.
// Inputs: dek (32-byte AES-256 DEK), payloadNonce (12-byte GCM nonce), aad (expected scope AAD), ciphertext (sealed payload).
// Outputs: Decrypted plaintext []byte, or ErrEnvelopeAuthentication if DEK length, nonce, or GCM tag fails.
func OpenPayloadWithDEK(dek, payloadNonce, aad, ciphertext []byte) ([]byte, error) {
	if len(dek) != AES256KeySize {
		return nil, ErrEnvelopeAuthentication
	}
	plaintext, err := openGCM(dek, payloadNonce, aad, ciphertext)
	if err != nil {
		return nil, ErrEnvelopeAuthentication
	}
	return plaintext, nil
}

// UnwrapDEK decrypts and authenticates the 32-byte DEK from a Version 1 local-KEK EnvelopeRecord.
//
// Purpose: Enables zero-downtime KMS key migration by unwrapping only the 32-byte DEK under verified scope AAD.
// Inputs: aad (expected scope AAD bytes), rec (EnvelopeRecord sealed under this EnvelopeSealer's KEK).
// Outputs: 32-byte plaintext DEK (caller must clear), or ErrEnvelopeAuthentication on KEK/AAD mismatch.
func (s *EnvelopeSealer) UnwrapDEK(aad []byte, rec EnvelopeRecord) ([]byte, error) {
	if rec.Version != EnvelopeVersionLocalKEK || rec.KEKID != s.kekID {
		return nil, ErrEnvelopeAuthentication
	}
	dek, err := openGCM(s.kek, rec.WrapNonce, aad, rec.WrappedDEK)
	if err != nil || len(dek) != AES256KeySize {
		return nil, ErrEnvelopeAuthentication
	}
	return dek, nil
}

// WrapDEK wraps an existing 32-byte DEK under this EnvelopeSealer's master KEK without re-encrypting payload ciphertext.
//
// Purpose: Re-binds an envelope's DEK to a new master KEK during zero-downtime tenant KMS upgrades or downgrades.
// Inputs: aad (scope AAD bytes), dek (32-byte DEK), ciphertext (existing payload ciphertext), payloadNonce (existing payload nonce).
// Outputs: EnvelopeRecord wrapped under s.kekID, or error on invalid DEK/RNG failure.
func (s *EnvelopeSealer) WrapDEK(aad, dek, ciphertext, payloadNonce []byte) (EnvelopeRecord, error) {
	if len(dek) != AES256KeySize || len(ciphertext) == 0 || len(payloadNonce) == 0 {
		return EnvelopeRecord{}, ErrEnvelopeAuthentication
	}
	wrappedDEK, wrapNonce, err := sealGCM(rand.Reader, s.kek, aad, dek)
	if err != nil {
		return EnvelopeRecord{}, err
	}
	return EnvelopeRecord{
		Version:      EnvelopeVersionLocalKEK,
		KEKID:        s.kekID,
		WrappedDEK:   wrappedDEK,
		WrapNonce:    wrapNonce,
		Ciphertext:   bytes.Clone(ciphertext),
		PayloadNonce: bytes.Clone(payloadNonce),
	}, nil
}

// Seal encrypts plaintext with a fresh random 32-byte DEK and wraps the DEK under the master KEK using AES-256-GCM.
//
// Purpose: Protects arbitrary-length secrets at rest while binding them cryptographically to scope AAD.
// Inputs: aad (additional authenticated data binding connection/env/direction/role), plaintext (non-empty secret bytes).
// Outputs: EnvelopeRecord containing wrapped DEK and ciphertext, or error if plaintext is empty or RNG fails.
func (s *EnvelopeSealer) Seal(aad, plaintext []byte) (EnvelopeRecord, error) {
	dek, ciphertext, payloadNonce, err := SealPayloadWithRandomDEK(aad, plaintext)
	if err != nil {
		return EnvelopeRecord{}, err
	}
	defer clear(dek)
	return s.WrapDEK(aad, dek, ciphertext, payloadNonce)
}

// Open unwraps the DEK using the master KEK and decrypts the envelope ciphertext after verifying scope AAD.
//
// Purpose: Transiently recovers raw secret bytes in memory for runtime signing/verification while blocking cross-scope use.
// Inputs: aad (expected scope AAD bytes), rec (EnvelopeRecord loaded from storage).
// Outputs: Decrypted plaintext []byte, or ErrEnvelopeAuthentication if AAD, KEK, or authentication tag mismatches.
func (s *EnvelopeSealer) Open(aad []byte, rec EnvelopeRecord) ([]byte, error) {
	dek, err := s.UnwrapDEK(aad, rec)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return OpenPayloadWithDEK(dek, rec.PayloadNonce, aad, rec.Ciphertext)
}

// SealJSON encrypts plaintext into an EnvelopeRecord and marshals it as compact JSON bytes for database storage.
//
// Purpose: Convenience wrapper producing a self-contained JSON byte blob for PostgreSQL encrypted_secret_envelope columns.
// Inputs: aad (scope AAD bytes), plaintext (raw secret bytes).
// Outputs: JSON-serialized EnvelopeRecord []byte, or error if sealing fails.
func (s *EnvelopeSealer) SealJSON(aad, plaintext []byte) ([]byte, error) {
	rec, err := s.Seal(aad, plaintext)
	if err != nil {
		return nil, err
	}
	return json.Marshal(rec)
}

// OpenJSON unmarshals a JSON-encoded EnvelopeRecord and decrypts its payload under the expected scope AAD.
//
// Purpose: Restores raw secret bytes in memory from a stored JSON envelope column while enforcing AAD isolation.
// Inputs: aad (expected scope AAD bytes), rawJSON (JSON-serialized EnvelopeRecord bytes).
// Outputs: Decrypted plaintext []byte, or ErrEnvelopeAuthentication on malformed JSON or failed GCM authentication.
func (s *EnvelopeSealer) OpenJSON(aad, rawJSON []byte) ([]byte, error) {
	var rec EnvelopeRecord
	if err := json.Unmarshal(rawJSON, &rec); err != nil {
		return nil, fmt.Errorf("%w: invalid envelope json", ErrEnvelopeAuthentication)
	}
	return s.Open(aad, rec)
}

// Purpose: Construct AES-GCM consistently for opening and sealing.
// Inputs: AES key.
// Outputs: Standard authenticated cipher or initialization error.
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: aes cipher: %w", err)
	}
	return cipher.NewGCM(block)
}

// sealGCM encrypts plaintext with AES-256-GCM using key, a fresh random nonce, and optional AAD.
//
// Purpose: Internal helper performing authenticated AES-256-GCM encryption.
// Inputs: key (32-byte AES key), aad (associated data), plaintext (bytes to encrypt).
// Outputs: (ciphertext, nonce, nil) on success, or error on cipher/RNG failure.
func sealGCM(random io.Reader, key, aad, plaintext []byte) ([]byte, []byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: aes gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, nil, fmt.Errorf("crypto: gcm nonce: %w", err)
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nonce, nil
}

// openGCM decrypts and authenticates an AES-256-GCM ciphertext using key, nonce, and expected AAD.
//
// Purpose: Internal helper performing authenticated AES-256-GCM decryption.
// Inputs: key (32-byte AES key), nonce (GCM nonce), aad (associated data), ciphertext (encrypted bytes + tag).
// Outputs: Decrypted plaintext []byte, or error if nonce size or GCM authentication fails.
func openGCM(key, nonce, aad, ciphertext []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, ErrEnvelopeAuthentication
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

// BuildPublicKeyBundleZIP packages an RSA public key PEM and its SHA-256 SPKI fingerprint manifest into a ZIP archive.
//
// Purpose: Generates ready-to-share custodian exchange bundles (`public_key.pem` + `FINGERPRINT.txt`) for bank onboarding.
// Inputs: connectionAlias (e.g. "nobu-qris"), environment ("sandbox" or "production"), pub (*rsa.PublicKey).
// Outputs: (ZIP archive []byte, 64-hex SHA-256 fingerprint string, error).
func BuildPublicKeyBundleZIP(connectionAlias, environment string, pub *rsa.PublicKey) ([]byte, string, error) {
	var buf bytes.Buffer
	return buildBundle(connectionAlias, environment, pub, &buf, zip.NewWriter(&buf))
}

// Purpose: Release an archive only after its public material and ZIP directory are complete.
// Inputs: Alias, environment, validated public key, output buffer and archive writer.
// Outputs: Complete bundle and fingerprint, or no output on error.
func buildBundle(connectionAlias, environment string, pub *rsa.PublicKey, buf *bytes.Buffer, archive bundleArchive) ([]byte, string, error) {

	der, err := marshalSPKI(pub, x509.MarshalPKIXPublicKey)
	if err != nil {
		return nil, "", err
	}
	pemBytes, fingerprint := publicPEM(der), fingerprintDER(der)
	alias := cmp.Or(strings.TrimSpace(connectionAlias), "snapd-connection")
	env := cmp.Or(strings.TrimSpace(environment), "sandbox")

	manifest := fmt.Appendf(nil,
		"Connection  : %s\nEnvironment : %s\nAlgorithm   : RSA-%d (SPKI PEM)\nSHA256-SPKI : %s\n",
		alias, env, pub.N.BitLen(), fingerprint,
	)
	if err := writeBundle(archive, pemBytes, manifest); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), fingerprint, nil
}

type bundleArchive interface {
	Create(string) (io.Writer, error)
	Close() error
}

// Purpose: Write both public files and finalize the archive before release.
// Inputs: Destination archive and serialized public material.
// Outputs: First entry or close failure.
func writeBundle(zw bundleArchive, pemBytes, manifest []byte) error {
	for _, entry := range []struct {
		name string
		data []byte
	}{{"public_key.pem", pemBytes}, {"FINGERPRINT.txt", manifest}} {
		file, err := zw.Create(entry.name)
		if err != nil {
			return fmt.Errorf("crypto: create %s: %w", entry.name, err)
		}
		if _, err = file.Write(entry.data); err != nil {
			return fmt.Errorf("crypto: write %s: %w", entry.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("crypto: finalize zip archive: %w", err)
	}
	return nil
}
