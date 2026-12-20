# AGENTS.md — `snapd-core/presets/banks/durianpay/virtual-account`

## 1. Folder Purpose
SNAP Virtual Account presets for **Durianpay** (`1.0.0.yaml`: create-va, inquiry-va, update-va).

## 2. Authoring Rules
- Keep `source.type: web_documentation` with the documentation page in `source.url`; status stays `community_contributed` until a maintainer confirms the preset against the provider's sandbox.
- The docs' digest example is truncated, so every vector is synthetic.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
