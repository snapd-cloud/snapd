# AGENTS.md — `snapd-core/presets/banks/nobu/qris-mpm`

## 1. Folder Purpose
Multi-version SNAP BI QRIS MPM Acquiring (`qris-mpm`) 4-leg presets for **Bank Nobu** (`1.3.9.yaml`, `1.4.5.yaml`).

## 2. Authoring Rules
- Keep `trailingSlash: preserve_verbatim` enabled so `/v2.0/access-token/b2b/`, `/v1.2/qr/qr-mpm-generate/`, `/v1.2/qr/qr-mpm-query/`, and `/v1.0/qr/qr-mpm-notify/` retain their mandatory trailing `/`.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: add positive and negative trailing-slash/tampered-body vectors before modifying any Nobu QRIS preset version.
