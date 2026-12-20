# AGENTS.md — `snapd-core/presets/banks/nobu`

## 1. Folder Purpose
Holds SNAP BI presets for **PT Bank Nationalnobu Tbk (`slug: nobu`)** across multiple payment methods (`qris-mpm/`, `emoney-inquiry/`) and versions.

## 2. Bank-Specific Invariants
- Nobu mandates **verbatim trailing slashes `/`** across mixed path versions (`/v2.0/`, `/v1.2/`, `/v1.0/`, `/v0.1/`) and issues **36-byte ASCII UUID** `Client Secret` values (`allowedByteLengths: [36, 64]`, `trailingSlash: preserve_verbatim`). The one exception is `qris-mpm/1.4.5-mock.yaml`, which mirrors a community mock server's slash-less routes.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: every Nobu preset must pass `snapd-cli preset verify`, including the mandatory official Nobu v2.4 §C golden vector.
