# AGENTS.md — `snapd-core/internal/crypto`

## 1. Folder Purpose
Provides pure, audited standard-library cryptographic primitives for `snapd-core`:
- Raw-byte `HMAC-SHA512` (supporting 36-byte ASCII UUID and 64-byte secrets identically)
- `RSASSA-PKCS1-v1_5` (`SHA-256`) key generation (2048/3072/4096), SPKI/PKCS#1 PEM encoding/parsing, normalized DER SPKI `SHA-256` fingerprinting, signing, and verification
- Scope-bound `AES-256-GCM` Envelope Encryption (`EnvelopeSealer`)
- Bank custodian `.zip` public-key bundle generation (`public_key.pem` + `FINGERPRINT.txt`)

## 2. Source Code Standards
- **NEVER** zero-pad, hash, or hex-decode partner `Client Secret` strings before `hmac.New(sha512.New, secret)`.
- **NEVER** implement custom cryptographic primitives; rely strictly on Go's `crypto/hmac`, `crypto/sha512`, `crypto/rsa`, `crypto/sha256`, `crypto/aes`, `crypto/cipher`, `crypto/x509`, and `crypto/rand`.
- Always compare MACs with `hmac.Equal` and zero ephemeral Data Encryption Keys (`defer clear(dek)`) immediately after envelope seal/open operations.
- Document every function and method with `Purpose:`, `Inputs:`, and `Outputs:`.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** in `crypto_test.go`: test known-answer golden vectors (Nobu 36B UUID vector `PdNqt5DmWY...`), cross-format SPKI vs PKCS#1 fingerprint equality, weak `< 2048-bit` RSA rejection, and cross-scope AAD tampering rejection (`> 90%` coverage).
