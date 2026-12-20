package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// migrationSource is where embeddedMigrations reads from; tests swap it to simulate a broken build.
var migrationSource fs.FS = migrationFiles

// migrationLockID is the PostgreSQL advisory lock key serializing snapd-core migrations across replicas.
const migrationLockID = 76273001

// createMigrationHistorySQL bootstraps the table recording which migrations are applied.
const createMigrationHistorySQL = `CREATE TABLE IF NOT EXISTS snapd_schema_migrations (
	version    INTEGER     PRIMARY KEY,
	name       TEXT        NOT NULL,
	checksum   TEXT        NOT NULL,
	applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`

// ErrMigrationChecksum reports that an already-applied migration file was edited after release.
var ErrMigrationChecksum = errors.New("store: applied migration was modified")

// Migration is one versioned schema change shipped as migrations/NNN_name.sql.
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string // hex SHA-256 of the file bytes
}

// MigrationState describes one migration as seen by this binary and by the database.
type MigrationState struct {
	Version   int
	Name      string
	Checksum  string
	Applied   bool
	AppliedAt time.Time
	Known     bool // false when the database has a version newer than this binary ships
	Modified  bool // true when the applied checksum differs from the shipped file
}

// File returns the canonical file name of the migration.
//
// Purpose: Names migrations consistently in errors, CLI output and documentation.
// Inputs: None (receiver).
// Outputs: "NNN_name.sql" with a zero-padded version of at least three digits.
func (m Migration) File() string {
	return fmt.Sprintf("%03d_%s.sql", m.Version, m.Name)
}

// newMigration builds a Migration and computes its checksum.
//
// Purpose: Single place where file bytes become a checksummed Migration.
// Inputs: version (positive), name (snake_case), raw (file bytes).
// Outputs: Migration with SQL and hex SHA-256 checksum.
func newMigration(version int, name string, raw []byte) Migration {
	sum := sha256.Sum256(raw)
	return Migration{Version: version, Name: name, SQL: string(raw), Checksum: hex.EncodeToString(sum[:])}
}

// embeddedMigrations returns the migrations compiled into the binary.
//
// Purpose: Source of truth for the schema version a snapd release requires.
// Inputs: None.
// Outputs: Ordered migrations, or a validation error for a malformed set.
func embeddedMigrations() ([]Migration, error) {
	return loadMigrations(migrationSource, "migrations")
}

// loadMigrations discovers NNN_name.sql files in dir and validates the set.
//
// Purpose: Rejects malformed names, duplicates and gaps so every release ships a contiguous 001..N history.
// Inputs: fsys (filesystem), dir (directory holding the files; subdirectories and non-.sql files are ignored).
// Outputs: Migrations sorted by version, or an error describing the first problem found.
func loadMigrations(fsys fs.FS, dir string) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("store: read migrations: %w", err)
	}
	var ms []Migration
	for _, e := range entries {
		base, isSQL := strings.CutSuffix(e.Name(), ".sql")
		if e.IsDir() || !isSQL {
			continue
		}
		num, name, _ := strings.Cut(base, "_")
		version, convErr := strconv.Atoi(num)
		if len(num) < 3 || convErr != nil || version < 1 || name == "" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			return nil, fmt.Errorf("store: invalid migration file name %q (want NNN_snake_case_name.sql, NNN >= 001)", e.Name())
		}
		raw, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("store: read migration %s: %w", e.Name(), err)
		}
		ms = append(ms, newMigration(version, name, raw))
	}
	if len(ms) == 0 {
		return nil, errors.New("store: no migrations found")
	}
	slices.SortFunc(ms, func(a, b Migration) int { return cmp.Compare(a.Version, b.Version) })
	for i, m := range ms {
		if m.Version != i+1 {
			return nil, fmt.Errorf("store: migration versions must be contiguous from 001: expected %03d, found %s", i+1, m.File())
		}
	}
	return ms, nil
}

// Migrate brings the database schema to the version this binary requires.
//
// Purpose: Called by `snapd-cli serve` before it accepts traffic, so a release that needs a migration always gets it.
// Inputs: ctx (migration context).
// Outputs: nil when the schema is current, or the error ApplyMigrations reports.
func (s *PostgresStore) Migrate(ctx context.Context) error {
	_, err := s.ApplyMigrations(ctx)
	return err
}

// ApplyMigrations applies every embedded migration the database has not recorded yet.
//
// Purpose: Versioned, checksummed, all-or-nothing schema upgrade safe for concurrent replicas.
// Inputs: ctx (migration context).
// Outputs: Migrations applied by this call (empty when already current), or an error.
func (s *PostgresStore) ApplyMigrations(ctx context.Context) ([]Migration, error) {
	ms, err := embeddedMigrations()
	if err != nil {
		return nil, err
	}
	return s.applyMigrations(ctx, ms)
}

// applyMigrations runs the pending migrations of ms in one transaction under an advisory lock.
//
// Purpose: Either the whole release's schema change lands, or nothing does; replicas wait for each other.
// Inputs: ctx (migration context), ms (ordered migrations shipped by the binary).
// Outputs: Newly applied migrations, ErrMigrationChecksum if an applied file changed, or a wrapped SQL error.
func (s *PostgresStore) applyMigrations(ctx context.Context, ms []Migration) ([]Migration, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: begin migration tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLockID); err != nil {
		return nil, fmt.Errorf("store: acquire migration lock: %w", err)
	}
	if _, err := tx.Exec(ctx, createMigrationHistorySQL); err != nil {
		return nil, fmt.Errorf("store: create snapd_schema_migrations: %w", err)
	}
	recorded, err := readMigrationHistory(ctx, tx)
	if err != nil {
		return nil, err
	}

	var applied []Migration
	for _, m := range ms {
		if rec, ok := recorded[m.Version]; ok {
			if rec.Checksum != m.Checksum {
				return nil, fmt.Errorf("%w: %s differs from the version applied on %s; add a new migration instead of editing an applied one",
					ErrMigrationChecksum, m.File(), rec.AppliedAt.UTC().Format(time.RFC3339))
			}
			continue
		}
		if _, err := tx.Exec(ctx, m.SQL); err != nil {
			return nil, fmt.Errorf("store: apply %s: %w", m.File(), err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO snapd_schema_migrations (version, name, checksum) VALUES ($1, $2, $3)`, m.Version, m.Name, m.Checksum); err != nil {
			return nil, fmt.Errorf("store: record %s: %w", m.File(), err)
		}
		applied = append(applied, m)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: commit migrations: %w", err)
	}
	return applied, nil
}

// MigrationStatus compares the embedded migrations with the database history without changing anything.
//
// Purpose: Backs `snapd-cli migrate status`; safe to run against a database that was never migrated.
// Inputs: ctx (query context).
// Outputs: One state per version (embedded and recorded), ordered by version, or an error.
func (s *PostgresStore) MigrationStatus(ctx context.Context) ([]MigrationState, error) {
	ms, err := embeddedMigrations()
	if err != nil {
		return nil, err
	}
	return s.migrationStatus(ctx, ms)
}

// migrationStatus merges shipped migrations ms with the recorded history.
//
// Purpose: Reports pending, applied, modified and newer-than-binary versions in one list.
// Inputs: ctx (query context), ms (ordered migrations shipped by the binary).
// Outputs: States ordered by version, or a wrapped query error.
func (s *PostgresStore) migrationStatus(ctx context.Context, ms []Migration) ([]MigrationState, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT to_regclass('snapd_schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return nil, fmt.Errorf("store: inspect snapd_schema_migrations: %w", err)
	}
	recorded := map[int]MigrationState{}
	if exists {
		var err error
		if recorded, err = readMigrationHistory(ctx, s.pool); err != nil {
			return nil, err
		}
	}
	states := make([]MigrationState, 0, max(len(ms), len(recorded)))
	for _, m := range ms {
		st := MigrationState{Version: m.Version, Name: m.Name, Checksum: m.Checksum, Known: true}
		if rec, ok := recorded[m.Version]; ok {
			st.Applied, st.AppliedAt, st.Modified = true, rec.AppliedAt, rec.Checksum != m.Checksum
			delete(recorded, m.Version)
		}
		states = append(states, st)
	}
	states = slices.AppendSeq(states, maps.Values(recorded))
	slices.SortFunc(states, func(a, b MigrationState) int { return cmp.Compare(a.Version, b.Version) })
	return states, nil
}

// migrationQuerier is satisfied by both pgx.Tx and *pgxpool.Pool.
type migrationQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// readMigrationHistory loads snapd_schema_migrations keyed by version.
//
// Purpose: Shared by the migrator (inside its locked transaction) and the read-only status report.
// Inputs: ctx (query context), q (transaction or pool).
// Outputs: Recorded states (Applied=true, Known=false until merged), or a wrapped query error.
func readMigrationHistory(ctx context.Context, q migrationQuerier) (map[int]MigrationState, error) {
	rows, err := q.Query(ctx, `SELECT version, name, checksum, applied_at FROM snapd_schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("store: read snapd_schema_migrations: %w", err)
	}
	states, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MigrationState, error) {
		st := MigrationState{Applied: true}
		err := row.Scan(&st.Version, &st.Name, &st.Checksum, &st.AppliedAt)
		return st, err
	})
	if err != nil {
		return nil, fmt.Errorf("store: scan snapd_schema_migrations: %w", err)
	}
	recorded := make(map[int]MigrationState, len(states))
	for _, st := range states {
		recorded[st.Version] = st
	}
	return recorded, nil
}
