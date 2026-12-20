# AGENTS.md — `snapd-core/presets/banks/faspay`

## 1. Folder Purpose
Holds SNAP BI presets for **Faspay (PT Media Indonusa, `slug: faspay`)**, a payment gateway (PJP).

## 2. Authoring Rules
- Faspay signs service calls and its callbacks with `RSA_SHA256_PKCS1_V15` over `HTTP_METHOD:RELATIVE_URL:BODY_DIGEST:TIMESTAMP`, with no `ACCESS_TOKEN` segment and no HMAC.
- Faspay's published sample key is RSA-4096; snapd accepts 2048, 3072 and 4096-bit keys.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
