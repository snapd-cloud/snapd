# AGENTS.md — `snapd-core/pkg/store`

## 1. Folder Purpose
Implements PostgreSQL persistence (`pgx/v5`) for `bank_presets`, `connections` (immutable `SHA-256`-locked preset snapshots), `partner_endpoints`, `key_versions` (with atomic `ACTIVE` → `VERIFY_ONLY` 24h rotation grace transactions), `app_api_keys` (`SHA-256` hashed), and append-only `audit_events` (`0 SECRET LOGGED`).

## 2. Source Code Standards
- **Zero Plaintext Secrets in SQL**: Store only `AES-256-GCM` KMS-wrapped byte envelopes (`encrypted_envelope`), public SPKI PEMs, and `SHA-256` API key hashes.
- Use Go 1.27 stdlib `uuid.NewV7()` for time-ordered primary keys and Go 1.26+ `errors.AsType[*pgconn.PgError](err)` to map PostgreSQL `23505` unique constraint violations cleanly to `ErrConflict`.
- Execute key rotations inside `pgx.Tx` database transactions so transitioning old `ACTIVE` keys to `VERIFY_ONLY` and inserting the new `ACTIVE` version is atomic.
- Document every function and method with `Purpose:`, `Inputs:`, and `Outputs:`.
- **Migrations** live in `migrate.go`: `Migrate`/`ApplyMigrations` apply pending versions from `migrations/` atomically under an advisory lock and record them in `snapd_schema_migrations`; `MigrationStatus` is read-only. `snapd-cli serve` always calls `Migrate` before serving (no opt-out). See `migrations/AGENTS.md` for the expand/contract rules.

## 3. Test-Driven Development (TDD) & Testcontainers
- Follow strict **TDD (`Red → Green → Refactor`)** in `postgres_test.go` using **real PostgreSQL 17 containers via [`testcontainers-go`](https://testcontainers.com)** (`testcontainers-go/modules/postgres`) — never mock SQL queries (`> 90%` coverage).
