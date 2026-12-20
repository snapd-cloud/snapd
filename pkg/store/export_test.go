package store

import (
	"context"
	"io/fs"
)

// LoadMigrations exposes migration discovery to the external store_test package.
//
// Purpose: Lets black-box tests validate file naming and ordering rules against in-memory filesystems.
// Inputs: fsys (filesystem holding the migrations), dir (directory inside fsys).
// Outputs: Ordered migrations, or the validation error loadMigrations reports.
func LoadMigrations(fsys fs.FS, dir string) ([]Migration, error) {
	return loadMigrations(fsys, dir)
}

// SetMigrationSource replaces the embedded migration files until the returned restore func runs.
//
// Purpose: Simulates a build that ships a malformed migration set (only from non-parallel tests).
// Inputs: fsys (filesystem with a "migrations" directory).
// Outputs: restore func that puts the embedded files back.
func SetMigrationSource(fsys fs.FS) (restore func()) {
	prev := migrationSource
	migrationSource = fsys
	return func() { migrationSource = prev }
}

// EmbeddedMigrations exposes the migrations compiled into the binary.
//
// Purpose: Lets tests build future migration sets on top of the shipped ones.
// Inputs: None.
// Outputs: Ordered embedded migrations, or a validation error.
func EmbeddedMigrations() ([]Migration, error) {
	return embeddedMigrations()
}

// ApplyMigrationSet applies an explicit migration set instead of the embedded one.
//
// Purpose: Simulates future releases (extra, failing or edited migrations) against a real PostgreSQL database.
// Inputs: ctx (migration context), ms (ordered migrations).
// Outputs: Migrations applied by this call, or the error applyMigrations reports.
func (s *PostgresStore) ApplyMigrationSet(ctx context.Context, ms []Migration) ([]Migration, error) {
	return s.applyMigrations(ctx, ms)
}

// MigrationStatusFor reports status against an explicit migration set.
//
// Purpose: Simulates an older binary that ships fewer migrations than the database has applied.
// Inputs: ctx (query context), ms (ordered migrations the simulated binary ships).
// Outputs: Per-version states, or the error migrationStatus reports.
func (s *PostgresStore) MigrationStatusFor(ctx context.Context, ms []Migration) ([]MigrationState, error) {
	return s.migrationStatus(ctx, ms)
}

// NewMigration builds a Migration with its checksum computed like embedded files.
//
// Purpose: Lets tests describe hypothetical NNN_name.sql files without touching disk.
// Inputs: version (positive number), name (lowercase snake_case), sql (statements).
// Outputs: Migration ready for ApplyMigrationSet.
func NewMigration(version int, name, sql string) Migration {
	return newMigration(version, name, []byte(sql))
}
