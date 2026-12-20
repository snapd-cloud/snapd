# AGENTS.md — `snapd-core/presets/banks/doku`

## 1. Folder Purpose
Holds SNAP BI presets for **DOKU (PT Nusa Satu Inti Artha, `slug: doku`)**, a payment gateway (PJP).

## 2. Authoring Rules
- The DOKU B2B token `X-TIMESTAMP` is UTC with a `Z` suffix; service calls use `+07:00`. Keep both in vectors.
- DOKU product paths carry a product prefix (`/virtual-accounts/bi-snap-va/v1.1/...`); the B2B token is `/authorization/v1/access-token/b2b`.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add or update the positive and negative `bundledVectors` first, then run `snapd-cli preset verify --dir presets/banks` and `go test ./pkg/preset -run 'TestBundledRepositoryPresetsCatalog|TestOfficialDocumentationPresetsCatalog'`.
