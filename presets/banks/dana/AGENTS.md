# AGENTS.md — `snapd-core/presets/banks/dana`

## 1. Folder Purpose
Holds SNAP BI presets for **DANA (PT Espay Debit Indonesia Koe, `slug: dana`)**, an e-wallet that exposes SNAP BI APIs like a bank. Payment methods: `direct-debit/` (from `otnansirk/php-snap-bi`) and `balance-inquiry/` (from the official DANA API documentation).

## 2. Authoring Rules
- Every DANA path ends in `.htm` (`/v1.0/access-token/b2b.htm`, `/v1.0/debit/payment.htm`, `/v1.0/balance-inquiry.htm`); keep it verbatim.
- DANA signs service calls with the partner's RSA key (`RSA_SHA256_PKCS1_V15`) over `HTTP_METHOD:RELATIVE_URL:BODY_DIGEST:TIMESTAMP`, with no `ACCESS_TOKEN` segment. RSA vectors carry a throwaway synthetic `publicKeyPem`, never a real key.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
