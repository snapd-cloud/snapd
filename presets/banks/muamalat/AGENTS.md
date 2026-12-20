# AGENTS.md — `snapd-core/presets/banks/muamalat`

## 1. Folder Purpose
Holds SNAP BI presets for **PT Bank Muamalat Indonesia Tbk (`slug: muamalat`)**: outbound account services (`bank-statement/`, `balance-inquiry/`, `account-inquiry/`, `disbursement/`) and the inbound biller flow (`virtual-account/`).

## 2. Authoring Rules
- Outbound paths live under `/bmi_snap/v1/` and the B2B token path is `/bmi_snap/v1/access/token/b2b` (two segments, `access/token`).
- Muamalat issues an 88-byte client secret: keep `88` in `secretPolicy.allowedByteLengths` and use the raw text as HMAC key bytes, never base64-decoded.
- Never allowlist the sandbox `/bmi_snap/v1/utilities/signature/*` helpers: they take private keys and secrets in request headers.
- The upstream Postman collections contain what look like live credentials and an internal host; never copy them into presets or vectors.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
