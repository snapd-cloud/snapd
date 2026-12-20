# AGENTS.md — `snapd-core/presets/banks/duitku`

## 1. Folder Purpose
Holds SNAP BI presets for **Duitku (`slug: duitku`)**, a payment gateway (PJP).

## 2. Authoring Rules
- Duitku service paths carry a per-product prefix (`/merchant/va/v1.0/...`, `/merchant/debit/v1.0/...`, `/merchant/qris/v1.0/...`, `/merchant/registration/v1.0/...`); B2B token is `/auth/v1.0/access-token/b2b`.
- Duitku callbacks are `RSA_SHA256_PKCS1_V15` over `HTTP_METHOD:RELATIVE_URL:BODY_DIGEST:TIMESTAMP` with no `ACCESS_TOKEN`.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
