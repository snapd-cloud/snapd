# AGENTS.md — `snapd-core/presets/banks`

## 1. Folder Purpose
Community catalog of declarative Indonesian SNAP BI bank presets organized hierarchically as `<bank-slug>/<payment-method>/<version>.yaml`. This layout lets a single bank support multiple SNAP payment methods (`qris-mpm`, `virtual-account`, `disbursement`, `emoney-inquiry`, `bank-statement`, `balance-inquiry`, `account-inquiry`, `direct-debit`) where each payment method evolves on its own specification version timeline. Besides banks, the catalog holds payment gateways and e-wallets that expose SNAP BI APIs (`dana`, `midtrans`, `nicepay`, `faspay`, `duitku`, `durianpay`, `doku`); their `bankName` is the provider's legal or brand name.

## 2. Contribution & Source Code Standards
- Use `snapd-cli preset add` to scaffold new bank/payment-method/version presets and `snapd-cli preset edit` to update metadata, status (`snapd_verified` vs `community_contributed`), `source` (`pdf_documentation`, `web_documentation`, `github_repository`, `official_sandbox_uat`), and `latestChanges`.
- Every `.yaml` file must bundle >= 1 positive and >= 1 negative test vector with synthetic (non-production) credentials, or a provider's officially published demo sample reproduced verbatim.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: run `snapd-cli preset verify --dir presets/banks` and `TestBundledRepositoryPresetsCatalog` in `internal/preset` on every addition or edit so zero unverified presets ever enter the catalog.
