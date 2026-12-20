# AGENTS.md — `snapd-core/internal/engine`

## 1. Folder Purpose
Core headless application service orchestrating:
- All 4 legs of mutual SNAP BI cryptography (`SignOutbound`, `VerifyInbound`)
- Automatic zero-code `SNAP_API_KEY` environment resolution (`snap_test_...` → `sandbox`, `snap_live_...` → `production`)
- Staged 2-phase connection onboarding with immutable `SHA-256` preset YAML snapshots
- 1-Click Zero-Downtime Key Rotation with configurable **24-Hour `VERIFY_ONLY` Grace Period**
- Emergency fail-closed `Pause Integration` and `Revoke Key` controls
- Multi-version, multi-payment-method bank preset contribution and editing

## 2. Source Code Standards
- Never return raw private keys or HMAC secrets from any method; only `IssueAppAPIKey` returns a newly generated `snap_test_...` / `snap_live_...` token **once** before storing its `SHA-256` digest.
- Enforce durable audit logging (`0 SECRET LOGGED`, stripping query strings via `stripQuery`) before returning successful runtime signing/verification responses.
- Inject `Clock` so anti-replay windows (`±5m`) and 24-hour `VERIFY_ONLY` expiration transitions are deterministically testable.
- RSA signing goes through `signRSAMemoized`: identical `(key version, scope AAD, SHA-256(StringToSign))` requests share one signature for 2 s (singleflight, bounded, errors never cached). It stores **signatures only**, never private keys; decrypted key material lives only for the duration of one vault call.
- Include `Purpose:`, `Inputs:`, and `Outputs:` comments above every function and method.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** in `engine_test.go` backed by real PostgreSQL 17 via **Testcontainers** (`> 90%` coverage), testing full 4-leg mutual handshakes, Sandbox-to-Production key switching, grace-period key overlap, and fail-closed pause/revocation.
