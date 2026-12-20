# AGENTS.md — `snapd-core/presets`

## 1. Folder Purpose
Root directory for declarative `snapd.cloud/v1` bank preset JSON Schema (`schema/`) and community-contributed Indonesian bank specifications (`banks/<slug>/<payment-method>/<version>.yaml`).

## 2. Authoring & Security Standards
- Presets are strictly declarative YAML (`apiVersion: snapd.cloud/v1`, `kind: BankPreset`) — zero executable scripts, templates, or unbounded regexes.
- Never commit real production `Client Secret`, private keys, live `X-CLIENT-KEY` values, or internal tenant URLs; use synthetic credentials in `bundledVectors` (or officially published public guidance vectors such as Nobu v2.4 §C).

## 3. Test-Driven Development (TDD) & Verification
- Every preset addition or edit must follow **TDD**: define positive and negative `bundledVectors` first and verify them via `snapd-cli preset verify` and `go test ./internal/preset`.
