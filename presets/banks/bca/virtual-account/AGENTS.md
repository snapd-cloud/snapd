# AGENTS.md — `snapd-core/presets/banks/bca/virtual-account`

## 1. Folder Purpose
SNAP BI Transfer Virtual Account (`virtual-account`) presets for **Bank BCA** (`1.0.0.yaml`, plus `1.0.0-php-snap-bi.yaml` covering the six Transfer VA calls of `otnansirk/php-snap-bi`), versioned independently from BCA's QRIS MPM specifications.

A `<specVersion>-<source>` suffix marks a community source whose routes differ from a maintainer-verified preset at the same spec version; it never replaces that preset.

## 2. Authoring Rules
- Keep `/openapi/v1.0/transfer-va/*` route allowlists, header mappings, and provenance metadata accurate and free of real tenant credentials.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: ensure every edit updates `lastChanged` + `latestChanges` and passes `snapd-cli preset verify`.
