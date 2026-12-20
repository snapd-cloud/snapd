# AGENTS.md — `snapd-core/pkg/store/migrations`

## 1. Folder Purpose
Versioned PostgreSQL schema migrations, embedded into the binary through `//go:embed migrations/*.sql` in `../migrate.go`. Applied versions are recorded with a SHA-256 checksum in `snapd_schema_migrations`.

## 2. Rules
- **File name**: `NNN_snake_case_name.sql`, contiguous from `001` (`002_add_partner_timeout.sql`). `loadMigrations` rejects gaps, duplicates and bad names, and a test fails the build if the embedded set is invalid.
- **Never edit a released file.** Add a new one. An applied migration whose checksum changed makes `snapd-cli serve` and `snapd-cli migrate` refuse to run (`ErrMigrationChecksum`).
- **Forced on startup.** `snapd-cli serve` always applies pending migrations before serving; there is no opt-out flag. All pending migrations of one release run in a single transaction under `pg_advisory_xact_lock(76273001)`, so never write `BEGIN`/`COMMIT` or `CREATE INDEX CONCURRENTLY`.
- **Expand/contract.** The previous release must keep running on the new schema. Release N only adds (nullable or defaulted columns, tables, indexes, backfills); release N+1 or later removes or renames what N stopped using. Never drop, rename, retype or tighten a column in the release that stops using it.
- `001_init.sql` stays idempotent (`IF NOT EXISTS`) so a database whose tables already exist without a migration history is adopted by re-running it.
- Never add columns designed to hold plaintext secrets, raw OAuth tokens, or unhashed `SNAP_API_KEY` values.

## 3. Test-Driven Development (TDD)
- Write the failing test first in `../migrate_test.go` or `../postgres_test.go` against real PostgreSQL 17 via **Testcontainers** (fresh database per test through `freshDatabase`), covering the upgrade from the previous schema, not only a clean install.
