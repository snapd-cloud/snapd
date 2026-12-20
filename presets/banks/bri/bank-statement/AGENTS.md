# AGENTS.md — `snapd-core/presets/banks/bri/bank-statement`

## 1. Folder Purpose
SNAP BI Bank Statement (`bank-statement`) presets for **Bank BRI** (`1.0.0.yaml`, `draft`), sourced from `otnansirk/php-snap-bi`.

## 2. Authoring Rules
- Keep `source.type: github_repository` with the upstream commit in `source.reference`; status stays `community_contributed` (or `draft`) until a maintainer confirms it against the bank's own documentation or UAT.
- BRI's B2B `X-TIMESTAMP` carries milliseconds (`.000+07:00`); keep the millisecond positive vector and the no-millisecond negative vector.
- The service path in `1.0.0.yaml` is copied verbatim from the source, which reuses its Mandiri path. Confirm it against BRI's API portal before promoting the status above `draft`.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
