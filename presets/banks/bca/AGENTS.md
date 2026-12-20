# AGENTS.md — `snapd-core/presets/banks/bca`

## 1. Folder Purpose
Holds SNAP BI presets for **PT Bank Central Asia Tbk (`slug: bca`)** across multiple payment methods (`qris-mpm/`, `virtual-account/`, `balance-inquiry/`, `bank-statement/`, `account-inquiry/`, `disbursement/`, `direct-debit-oneklik/`) and specification versions.

## 2. Authoring Rules
- Keep each payment method in its own subfolder (`<payment-method>/<version>.yaml`) with accurate `web_documentation` / `pdf_documentation` provenance and synthetic test vectors.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: verify every new or edited BCA version against bundled positive and negative golden vectors via `snapd-cli preset verify` before committing.
