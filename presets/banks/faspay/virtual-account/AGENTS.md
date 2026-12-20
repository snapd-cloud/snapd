# AGENTS.md — `snapd-core/presets/banks/faspay/virtual-account`

## 1. Folder Purpose
SNAP Virtual Account presets for **Faspay** (`1.0.0.yaml`: outbound create-va and Faspay's inbound VA inquiry).

## 2. Authoring Rules
- Keep `source.type: web_documentation` with the documentation page in `source.url`; status stays `community_contributed` until a maintainer confirms the preset against the provider's sandbox.
- Positive vectors marked `official` are copied verbatim from the provider's published samples (demo keys and secrets the provider made public); never replace them with real merchant credentials. All other vectors use synthetic credentials and a throwaway RSA key.
- Use the X-SIGNATURE shown under 'Generated Signature' on the Faspay page; the header sample on the same page has typos.
- No B2B token leg until Faspay documents the token endpoint.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
