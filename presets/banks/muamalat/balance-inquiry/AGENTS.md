# AGENTS.md — `snapd-core/presets/banks/muamalat/balance-inquiry`

## 1. Folder Purpose
SNAP BI Balance Inquiry (`1.0.0.yaml`, `draft`: path taken from the collection's endpoint variables only) presets for **Bank Muamalat**, sourced from `erickfrmnsyah/bmi-snapbi-integration`.

## 2. Authoring Rules
- Keep `source.type: github_repository` with the upstream commit in `source.reference`; status stays `community_contributed` (or `draft`) until a maintainer confirms it against the bank's own documentation or UAT.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
