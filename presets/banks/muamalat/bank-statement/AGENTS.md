# AGENTS.md — `snapd-core/presets/banks/muamalat/bank-statement`

## 1. Folder Purpose
SNAP BI Bank Statement (`1.0.0.yaml`, `POST /bmi_snap/v1/bank-statement`), the one outbound call the source collection actually exercises presets for **Bank Muamalat**, sourced from `erickfrmnsyah/bmi-snapbi-integration`.

## 2. Authoring Rules
- Keep `source.type: github_repository` with the upstream commit in `source.reference`; status stays `community_contributed` (or `draft`) until a maintainer confirms it against the bank's own documentation or UAT.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
