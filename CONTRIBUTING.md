# Contributing to `snapd-core`

Thank you for contributing to **`snapd-core`** (`Apache-2.0`), the open-source SNAP BI cryptographic engine and community bank preset catalog!

## 1. Contributing or Editing a Bank Preset (`presets/banks/`)

One bank (`slug`, e.g. `bca`, `nobu`, `mandiri`, `bri`) can have **multiple SNAP payment methods** (`qris-mpm`, `virtual-account`, `disbursement`, `account-inquiry`, `direct-debit`, `emoney-inquiry`), and each payment method can have **multiple independent versions** (`1.0.0`, `1.1.0`, `1.4.5`, `2.0.0`).

Files live at:
```text
presets/banks/<slug>/<payment-method>/<version>.yaml
```

### Required Metadata on Every Preset
- `bankName`: Official legal name of the bank (e.g. `"PT Bank Nationalnobu Tbk"`).
- `slug`: Lowercase kebab-case bank slug (`"nobu"`, `"bca"`).
- `paymentMethod`: Lowercase kebab-case SNAP service slug (`"qris-mpm"`, `"virtual-account"`, `"disbursement"`).
- `version`: Specification version string for that payment method (`"1.4.5"`, `"2.0.0"`).
- `description`: Technical summary of endpoint behavior and bank-specific quirks (e.g. 36-byte UUID secrets, mandatory trailing `/`, unminified body hashing).
- `source`: Provenance information:
  - `type`: `pdf_documentation` | `web_documentation` | `github_repository` | `official_sandbox_uat`
  - `title`: Name of the specification document, web developer portal, or GitHub repository
  - `url`: Required `https://` URL when `type` is `web_documentation` or `github_repository`
  - `reference`: Section, edition, or commit SHA reference
  - `contributors`: List of contributor GitHub handles
- `status`: `community_contributed` (for new PRs) or `snapd_verified` (promoted after maintainer golden-vector review), `draft`, or `deprecated`.
- `lastChanged`: RFC3339 UTC timestamp (`"2026-12-19T00:00:00Z"`).
- `latestChanges`: Concise summary of what was added or changed in the latest revision.
- `bundledVectors`: At least **1 positive** (`expectValid: true`) and **1 negative** (`expectValid: false`) synthetic/reference test vector (**NEVER** commit real production secrets or live Client IDs!).

### CLI Workflow (`snapd-cli preset`)

`snapd-cli` is the single snapd binary (`snapd-cli serve` runs the daemon). From a checkout use `go run ./cmd/snapd-cli`, or run the published image: `docker run --rm ghcr.io/snapd-cloud/snapd:latest preset list`.

1. **Add a new bank / payment method / version**:
   ```bash
   go run ./cmd/snapd-cli preset add \
     --dir presets/banks \
     --bank-name "PT Bank Syariah Indonesia Tbk" \
     --slug bsi \
     --payment-method qris-mpm \
     --version 1.0.0 \
     --description "BSI SNAP BI QRIS MPM v1.0.0" \
     --source-type web_documentation \
     --source-title "BSI Developer Portal" \
     --source-url "https://developer.bankbsi.co.id" \
     --contributor "@your-github" \
     --latest-changes "Initial BSI QRIS MPM v1.0.0 preset."
   ```

2. **Edit an existing preset contribution**:
   ```bash
   go run ./cmd/snapd-cli preset edit \
     --dir presets/banks \
     --slug bsi \
     --payment-method qris-mpm \
     --version 1.0.0 \
     --description "Updated BSI SNAP QRIS MPM v1.0.0 rules" \
     --latest-changes "Clarified callback header rules." \
     --author "@your-github"
   ```

3. **Verify all presets and golden vectors**:
   ```bash
   go run ./cmd/snapd-cli preset verify --dir presets/banks
   ```

## 2. Go Engineering & TDD Rules

- **Test-Driven Development (TDD)**: Write failing unit/integration tests first (`Red → Green → Refactor`). Total test coverage must remain **`> 90%`** using real PostgreSQL via [`testcontainers-go`](https://testcontainers.com).
- **Modern Go 1.27**: Follow `JetBrains/go-modern-guidelines` (`use-modern-go`).
- **Function Comments**: Every function and method must have a structured doc comment above it containing `Purpose:`, `Inputs:`, and `Outputs:` (enforced automatically by `doc_comments_test.go`).
- **Per-Folder `AGENTS.md`**: Any new folder must include an `AGENTS.md` describing its purpose, source conventions, and TDD rules.

## 3. Database Migrations (`pkg/store/migrations/`)

`snapd-cli serve` applies every pending migration before it serves traffic, and there is no way to skip it, so a migration ships to every install with the release that contains it.

- **Add a new file, never edit an applied one.** Name it `NNN_snake_case_name.sql` with the next number (`002_add_partner_timeout.sql`). Versions must be contiguous from `001`. Changing a released file makes `snapd-cli serve` refuse to start (checksum mismatch).
- **Write it TDD-first** against real PostgreSQL in `pkg/store/migrate_test.go` / `postgres_test.go` (Testcontainers).
- **No `BEGIN`/`COMMIT` and no `CREATE INDEX CONCURRENTLY`**: all pending migrations of a release run in one transaction.
- **Expand/contract.** The previous release must keep working on the new schema (rolling updates, rollbacks):
  - Release N (*expand*): add nullable columns or columns with defaults, new tables, new indexes; backfill in the same file if needed. Code writes both old and new shapes.
  - Release N+1 (*contract*): once no supported release reads the old shape, drop or rename it in a new migration.
  - Never rename or drop a column, tighten a constraint, or change a type in the same release that stops using it.
- **No plaintext secrets** in any column (see the root `AGENTS.md`).

## 4. Pull Requests & CI

Open pull requests against `main` (or a `release` / `release/**` branch for fixes to a release line). `.github/workflows/ci.yml` runs automatically:
- **Go changes** (`*.go`, `go.mod`, `go.sum`): `go vet ./...` and `go test -race ./...` (real PostgreSQL via Testcontainers) with a **≥ 90%** total coverage gate.
- **Preset changes** (`presets/**`): `snapd-cli preset verify --dir presets/banks` (schema rules + every positive and negative golden vector).

The **CI result** check must be green before merging. Release images are published by maintainers through the manual `release-image.yml` workflow from the `release` branch.
