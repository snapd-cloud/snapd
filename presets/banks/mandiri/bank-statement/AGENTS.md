# AGENTS.md — `snapd-core/presets/banks/mandiri/bank-statement`

## 1. Folder Purpose
SNAP BI Bank Statement (`bank-statement`) presets for **Bank Mandiri** (`2.0.0.yaml`, `POST /openapi/transactions/v2.0/bank-statement`), sourced from `otnansirk/php-snap-bi`.

## 2. Authoring Rules
- Keep `source.type: github_repository` with the upstream commit in `source.reference`; status stays `community_contributed` (or `draft`) until a maintainer confirms it against the bank's own documentation or UAT.
- Mandiri places a product segment before the version (`/openapi/auth/v2.0/access-token/b2b`, `/openapi/transactions/v2.0/...`); never normalize it away.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
