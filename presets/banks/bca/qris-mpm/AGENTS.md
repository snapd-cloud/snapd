# AGENTS.md — `snapd-core/presets/banks/bca/qris-mpm`

## 1. Folder Purpose
Multi-version SNAP BI QRIS Merchant Presented Mode (`qris-mpm`) presets for **Bank BCA** (`1.0.0.yaml`, `1.1.0.yaml`, `2.0.0.yaml`), allowing legacy and modern QRIS services to coexist safely.

## 2. Authoring Rules
- Preserve immutable historical versions (`1.0.0`, `1.1.0`) when publishing newer specs (`2.0.0`); record all edits in `latestChanges` and `changelog`.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: write/update positive and negative `bundledVectors` first and verify via `snapd-cli preset verify`.
