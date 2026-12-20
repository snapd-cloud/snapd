# AGENTS.md — `snapd-core/presets/banks/muamalat/virtual-account`

## 1. Folder Purpose
SNAP BI inbound biller Virtual Account (`1.0.0.yaml`, `INBOUND_ONLY`: Muamalat calls the merchant's B2B token, `transfer-va/inquiry` and `transfer-va/payment-va`) presets for **Bank Muamalat**, sourced from `erickfrmnsyah/bmi-snapbi-integration`.

## 2. Authoring Rules
- Keep `source.type: github_repository` with the upstream commit in `source.reference`; status stays `community_contributed` (or `draft`) until a maintainer confirms it against the bank's own documentation or UAT.
- Paths are relative to the merchant's registered callback base; workspaces copy the preset and add their own prefix (the source used `/snap/<institution>`).

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
