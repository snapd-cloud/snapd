# AGENTS.md — `snapd-core/presets/banks/bri/disbursement`

## 1. Folder Purpose
SNAP BI Interbank & Intrabank Disbursement (`disbursement`) presets for **Bank BRI** (`1.1.0.yaml`), demonstrating community-contributed `github_repository` provenance and `raw_bytes_unminified` body hashing.

## 2. Authoring Rules
- Maintain positive and negative synthetic vectors testing unminified JSON body sensitivity; promote `status` to `snapd_verified` via `snapd-cli preset edit` once UAT vectors are confirmed.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: run `snapd-cli preset verify` and `go test ./internal/preset` on all edits.
