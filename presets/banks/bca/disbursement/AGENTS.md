# AGENTS.md — `snapd-core/presets/banks/bca/disbursement`

## 1. Folder Purpose
SNAP BI transfer (`disbursement`) presets for **Bank BCA** (`1.0.0.yaml`: intrabank, interbank, RTGS, SKN), sourced from `otnansirk/php-snap-bi`.

## 2. Authoring Rules
- Keep `source.type: github_repository` with the upstream commit in `source.reference`; status stays `community_contributed` (or `draft`) until a maintainer confirms it against the bank's own documentation or UAT.
- Interbank online transfer lives at `/openapi/v2.0/transfer-interbank` while the others stay on `/v1.0/`; keep the mixed path versions verbatim.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
