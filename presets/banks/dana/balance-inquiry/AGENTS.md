# AGENTS.md — `snapd-core/presets/banks/dana/balance-inquiry`

## 1. Folder Purpose
SNAP balance inquiry presets for **DANA** (`1.0.0.yaml`, DANA Widget `POST /v1.0/balance-inquiry.htm`), sourced from the official DANA API documentation.

## 2. Authoring Rules
- Keep `source.type: web_documentation` with the documentation page in `source.url`; status stays `community_contributed` until a maintainer confirms the preset against the provider's sandbox.
- This is a B2B2C call: the customer token goes in `Authorization-Customer` and `additionalInfo.accessToken`, not in the string to sign.
- The docs' sample X-SIGNATURE is a placeholder, so vectors are synthetic.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
