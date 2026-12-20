# AGENTS.md — `snapd-core/internal/preset`

## 1. Folder Purpose
Defines the declarative `snapd.cloud/v1` (`BankPreset`) YAML schema, strict validator, cryptographic golden-vector verifier (`VerifyVectors`), contributor scaffolding, atomic filesystem `Catalog` (`Add`, `Edit`, `List`, `Get`, `VerifyAll`), and OSS export sanitizer.

## 2. Source Code Standards
- **Multi-Version & Multi-Payment-Method Support**: Key presets uniquely by `(slug, paymentMethod, version)` so a single bank (e.g. `bca` or `nobu`) can support multiple SNAP payment methods (`qris-mpm`, `virtual-account`, `disbursement`, `emoney-inquiry`) with independent versions (`1.0.0`, `1.1.0`, `1.4.5`, `2.0.0`).
- **Mandatory Provenance & Lifecycle Metadata**: Require `bankName`, `slug`, `paymentMethod`, `version`, `description`, `source` (`pdf_documentation`, `web_documentation`, `github_repository`, `official_sandbox_uat`), `status` (`snapd_verified`, `community_contributed`, `draft`, `deprecated`), `lastChanged` (RFC3339 UTC), and `latestChanges`.
- **Non-Turing-Complete Strict Decoding**: Always parse YAML with `dec.KnownFields(true)` and forbid arbitrary scripts/regexes. Write edited YAML files atomically via sibling temp files + `os.Rename`.
- Document every function and method with `Purpose:`, `Inputs:`, and `Outputs:`.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** in `preset_test.go`, testing schema rejections, multi-version/multi-method additions and edits, changelog appends, and `VerifyAll()` across all bundled `presets/banks/` files (`> 90%` coverage).
