# AGENTS.md — `snapd-core/presets/banks/duitku/virtual-account`

## 1. Folder Purpose
SNAP `virtual-account` presets for **Duitku** (`1.0.0.yaml`: transfer-va create/update/inquiry/delete/status and the payment callback).

## 2. Authoring Rules
- Keep `source.type: web_documentation` with the documentation page in `source.url`; status stays `community_contributed` until a maintainer confirms the preset against the provider's sandbox.
- Duitku publishes no signature samples, so every vector is synthetic.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
