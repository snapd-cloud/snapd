# AGENTS.md — `snapd-core/presets/banks/bri`

## 1. Folder Purpose
Holds SNAP BI presets for **PT Bank Rakyat Indonesia (Persero) Tbk (`slug: bri`)** across payment methods (`disbursement/`, `bank-statement/`, etc.).

## 2. Authoring Rules
- Record exact provenance (`github_repository`, `web_documentation`, or `pdf_documentation`) and body canonicalization mode (`raw_bytes_unminified` vs `json_compact_utf8`) per payment method version.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: verify every BRI preset version with positive and negative golden vectors via `snapd-cli preset verify`.
