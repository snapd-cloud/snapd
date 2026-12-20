# AGENTS.md — `snapd-core/presets/banks/doku/virtual-account`

## 1. Folder Purpose
SNAP Virtual Account presets for **DOKU** (`1.0.0.yaml`: create/update/delete/inquiry VA, plus DOKU's inquiry and payment notification to the merchant).

## 2. Authoring Rules
- Keep `source.type: web_documentation` with the documentation page in `source.url`; status stays `community_contributed` until a maintainer confirms the preset against the provider's sandbox.
- Inbound paths are DOKU's examples; each merchant replaces them with the Inquiry/Notification URLs registered with DOKU.
- DOKU's symmetric sample hides its client secret, so vectors are synthetic; the service body is DOKU's sample, whose digest matches the docs.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
