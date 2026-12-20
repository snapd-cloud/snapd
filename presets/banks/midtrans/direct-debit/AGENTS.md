# AGENTS.md — `snapd-core/presets/banks/midtrans/direct-debit`

## 1. Folder Purpose
BI-SNAP direct debit presets for **Midtrans** (`1.0.0.yaml`: B2B token, `debit/payment-host-to-host`, `registration-account-binding`).

## 2. Authoring Rules
- Keep `source.type: web_documentation` with the documentation page in `source.url`; status stays `community_contributed` until a maintainer confirms the preset against the provider's sandbox.
- Positive vectors marked `official` are copied verbatim from the provider's published samples (demo keys and secrets the provider made public); never replace them with real merchant credentials. All other vectors use synthetic credentials and a throwaway RSA key.
- The official transactional sample publishes only the body digest, so its vector uses `precomputedBodyDigest`.
- Merchant notifications (`/v1.0/debit/notify`, `/v1.0/qr/qr-mpm-notify`) stay out until Midtrans documents how they are signed.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
