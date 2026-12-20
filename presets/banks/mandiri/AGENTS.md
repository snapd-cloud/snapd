# AGENTS.md — `snapd-core/presets/banks/mandiri`

## 1. Folder Purpose
Holds SNAP BI presets for **PT Bank Mandiri (Persero) Tbk (`slug: mandiri`)** aligned with ASPI Standar Teknis dan Keamanan SNAP baselines.

## 2. Authoring Rules
- Organize each SNAP payment method (`virtual-account/`, `bank-statement/`, etc.) in its own subdirectory with explicit versioned `.yaml` files and `web_documentation` / `pdf_documentation` provenance.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: validate all Mandiri presets and golden vectors via `snapd-cli preset verify`.
