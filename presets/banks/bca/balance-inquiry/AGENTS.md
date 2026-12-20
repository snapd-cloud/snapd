# AGENTS.md — `snapd-core/presets/banks/bca/balance-inquiry`

## 1. Folder Purpose
SNAP BI Balance Inquiry (`balance-inquiry`) presets for **Bank BCA** (`1.0.0.yaml`, `POST /openapi/v1.0/balance-inquiry`), sourced from `tentendigital-id/Snap-BCA-API` and cross-checked with `otnansirk/php-snap-bi`.

## 2. Authoring Rules
- Keep `source.type: github_repository` with the upstream commit in `source.reference`; status stays `community_contributed` (or `draft`) until a maintainer confirms it against the bank's own documentation or UAT.
- Outbound only: BCA never calls the partner for this method.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
