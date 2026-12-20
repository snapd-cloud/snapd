# AGENTS.md — `snapd-core/internal/provider`

## 1. Folder Purpose
Defines KMS/HSM provider interfaces (`RuntimeProvider`, `KeyAdminProvider`, `EnvelopeProvider`) and implements the `LocalVault` `AES-256-GCM` Envelope Encryption adapter bootstrapped from immutable `SNAP_KMS_*` environment variables.

## 2. Source Code Standards
- Bind every sealed RSA key and 36B/64B HMAC secret to deterministic scope Additional Authenticated Data (`ScopeAAD(connection, environment, direction, role)`) so cross-partner or Sandbox/Production envelope substitution fails authentication immediately.
- Zero plaintext key material (`defer clear(...)`) immediately after sealing, signing, or MAC evaluation.
- **Never cache key material.** No provider may keep an unwrapped DEK, private key, or HMAC secret between calls (no TTL caches, no parsed-key maps): every sign/verify unwraps through the KEK or KMS again.
- `SignRSA` / `SignRSAEnvelope` receives an already-computed `[32]byte` SHA-256 digest and signs it once without double-hashing.
- Document every function and method with `Purpose:`, `Inputs:`, and `Outputs:`.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** in `provider_test.go`, testing hex/Base64 master key bootstrap, health probes, RSA/HMAC parity against golden vectors, cross-scope AAD rejection, and key disable/destroy transitions (`> 90%` coverage).
