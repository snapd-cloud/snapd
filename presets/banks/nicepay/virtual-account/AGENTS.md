# AGENTS.md — `snapd-core/presets/banks/nicepay/virtual-account`

## 1. Folder Purpose
SNAP Virtual Account presets for **NICEPAY** (`1.0.0.yaml`: create-va, status, delete-va, and the payment notification).

## 2. Authoring Rules
- Keep `source.type: web_documentation` with the documentation page in `source.url`; status stays `community_contributed` until a maintainer confirms the preset against the provider's sandbox.
- Positive vectors marked `official` are copied verbatim from the provider's published samples (demo keys and secrets the provider made public); never replace them with real merchant credentials. All other vectors use synthetic credentials and a throwaway RSA key.
- The `IONPAYTEST` demo key pair and `DEMO_CLIENT_SECRET_0123456789` come from NICEPAY's docs and are valid on no environment.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
