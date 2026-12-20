# AGENTS.md — `snapd-core/presets/banks/bca/bank-statement`

## 1. Folder Purpose
SNAP BI Bank Statement (`bank-statement`) presets for **Bank BCA** (`1.0.0.yaml`, `POST /openapi/v1.0/bank-statement`), sourced from `tentendigital-id/Snap-BCA-API` and cross-checked with `otnansirk/php-snap-bi`.

## 2. Authoring Rules
- Keep `source.type: github_repository` with the upstream commit in `source.reference`; status stays `community_contributed` (or `draft`) until a maintainer confirms it against the bank's own documentation or UAT.
- The statement window (`fromDateTime`..`toDateTime`) is at most 31 days; this is request validation, not a signing rule.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
