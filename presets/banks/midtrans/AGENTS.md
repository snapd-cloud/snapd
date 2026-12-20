# AGENTS.md — `snapd-core/presets/banks/midtrans`

## 1. Folder Purpose
Holds SNAP BI presets for **Midtrans (PT Midtrans, `slug: midtrans`)**, a payment gateway (PJP) that exposes the BI-SNAP Core API.

## 2. Authoring Rules
- Paths are `/v1.0/<service-group>/<operation>` on `merchants.sbx.midtrans.com` / `merchants.midtrans.com`; Get Auth Code uses the separate `merchants-app.*` host.
- Midtrans client secrets are 32 bytes, so `secretPolicy.allowedByteLengths` must include `32`.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
