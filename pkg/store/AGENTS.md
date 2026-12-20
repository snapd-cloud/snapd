# AGENTS.md — `snapd-core/pkg/store`

## 1. Folder Purpose
Implements PostgreSQL persistence (`pgx/v5`) for `bank_presets`, `bank_credentials` (one bank's shared 4-leg credential with nullable per-environment grace overrides, 0..720 h), `credential_versions` (versioned bundles of identifiers and key references; exactly one `ACTIVE` per credential environment, older ones `VERIFY_ONLY` until their grace window ends or an operator retires them), `key_versions` (sealed key material owned by a credential), `connections` (bank + payment method + immutable `SHA-256`-locked preset snapshot, pointing at one credential, with optional per-environment base URL overrides), `app_api_keys` (`SHA-256` hashed), and append-only `audit_events` (`0 SECRET LOGGED`).

## 2. Source Code Standards
- **Zero Plaintext Secrets in SQL**: Store only `AES-256-GCM` KMS-wrapped byte envelopes (`encrypted_envelope`), public SPKI PEMs, and `SHA-256` API key hashes.
- Use Go 1.27 stdlib `uuid.NewV7()` for time-ordered primary keys and Go 1.26+ `errors.AsType[*pgconn.PgError](err)` to map PostgreSQL `23505` unique constraint violations cleanly to `ErrConflict`.
- Every credential change goes through `ReviseCredential`: one `pgx.Tx` locks the `bank_credentials` row, inserts new key material, and either edits the `ACTIVE` version in place or supersedes it (`VERIFY_ONLY` with `verify_until`, or `RETIRED` when the grace is 0) and inserts the next version. Retire and extend only touch a `VERIFY_ONLY` version inside its window; extend is capped at 720 h after the rotation.
- A credential's `name` is immutable: it is part of every envelope's AAD scope.
- Document every function and method with `Purpose:`, `Inputs:`, and `Outputs:`.
- **Migrations** live in `migrate.go`: `Migrate`/`ApplyMigrations` apply pending versions from `migrations/` atomically under an advisory lock and record them in `snapd_schema_migrations`; `MigrationStatus` is read-only. `snapd-cli serve` always calls `Migrate` before serving (no opt-out). See `migrations/AGENTS.md` for the expand/contract rules.

## 3. Test-Driven Development (TDD) & Testcontainers
- Follow strict **TDD (`Red → Green → Refactor`)** in `postgres_test.go` using **real PostgreSQL 17 containers via [`testcontainers-go`](https://testcontainers.com)** (`testcontainers-go/modules/postgres`) — never mock SQL queries (`> 90%` coverage).
