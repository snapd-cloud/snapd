# AGENTS.md — `snapd-core/presets/banks/durianpay`

## 1. Folder Purpose
Holds SNAP BI presets for **Durianpay (`slug: durianpay`)**, a payment gateway (PJP).

## 2. Authoring Rules
- The Durianpay client key doubles as `X-PARTNER-ID`. The token example uses a millisecond `X-TIMESTAMP`, which must be signed exactly as sent.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
