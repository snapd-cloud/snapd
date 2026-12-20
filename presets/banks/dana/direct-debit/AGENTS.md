# AGENTS.md — `snapd-core/presets/banks/dana/direct-debit`

## 1. Folder Purpose
SNAP BI direct debit (`direct-debit`) presets for **DANA** (`1.0.0.yaml`, `POST /v1.0/debit/payment.htm`), sourced from `otnansirk/php-snap-bi`.

## 2. Authoring Rules
- Keep `source.type: github_repository` with the upstream commit in `source.reference`; status stays `community_contributed` (or `draft`) until a maintainer confirms it against the bank's own documentation or UAT.
- The OAuth `get-auth-code` browser redirect and its `seamlessSign` are outside the preset's scope.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
