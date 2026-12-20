# AGENTS.md — `snapd-core/presets/banks/nicepay`

## 1. Folder Purpose
Holds SNAP BI presets for **NICEPAY (PT Ionpay Networks, `slug: nicepay`)**, a payment gateway (PJP).

## 2. Authoring Rules
- Every NICEPAY URL sits under `/nicepay` on the host, but the service string to sign starts after it (`/api/v1.0/...`). Allowlist the signed path and document that the base URL must include `/nicepay`.
- NICEPAY notifications are `RSA_SHA256_PKCS1_V15` over `CLIENT_KEY|TIMESTAMP` with a separate notification key pair, not HMAC.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
