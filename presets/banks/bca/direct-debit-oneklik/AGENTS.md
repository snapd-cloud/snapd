# AGENTS.md — `snapd-core/presets/banks/bca/direct-debit-oneklik`

## 1. Folder Purpose
SNAP BI OneKlik direct debit (`direct-debit-oneklik`) presets for **Bank BCA** (`1.0.0.yaml`: `payment-host-to-host` and `status`), sourced from `otnansirk/php-snap-bi`.

## 2. Authoring Rules
- Keep `source.type: github_repository` with the upstream commit in `source.reference`; status stays `community_contributed` (or `draft`) until a maintainer confirms it against the bank's own documentation or UAT.
- OneKlik paths carry the `/oneklik/` product prefix before the version segment (`/openapi/oneklik/v1.0/...`).

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestCommunityGitHubPresetsCatalog'`.
