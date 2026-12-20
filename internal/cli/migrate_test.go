package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/snapd-cloud/snapd/pkg/store"
)

// fakeMigrator is an in-memory migrator for CLI tests.
type fakeMigrator struct {
	applied   []store.Migration
	states    []store.MigrationState
	applyErr  error
	statusErr error
	closed    bool
}

// ApplyMigrations returns the configured result.
//
// Purpose: Simulates store.PostgresStore.ApplyMigrations without a database.
// Inputs: context (ignored).
// Outputs: Configured migrations and error.
func (f *fakeMigrator) ApplyMigrations(context.Context) ([]store.Migration, error) {
	return f.applied, f.applyErr
}

// MigrationStatus returns the configured result.
//
// Purpose: Simulates store.PostgresStore.MigrationStatus without a database.
// Inputs: context (ignored).
// Outputs: Configured states and error.
func (f *fakeMigrator) MigrationStatus(context.Context) ([]store.MigrationState, error) {
	return f.states, f.statusErr
}

// Close records that the CLI released the connection.
//
// Purpose: Lets tests assert the database pool is always closed.
// Inputs: None.
// Outputs: None.
func (f *fakeMigrator) Close() { f.closed = true }

// TestRunMigrate verifies `snapd-cli migrate [up|status]` output and exit codes.
//
// Purpose: Pins the operator contract of the migration command without a database.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestRunMigrate(t *testing.T) {
	t.Parallel()

	at := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	env := map[string]string{"SNAP_DATABASE_URL": "postgres://u:p@db:5432/snapd"}
	cases := []struct {
		name     string
		args     []string
		env      map[string]string
		fake     *fakeMigrator
		openErr  error
		wantCode int
		wantOut  []string
		wantErr  string
		wantOpen bool
	}{
		{name: "default is up, nothing pending", args: nil, env: env, fake: &fakeMigrator{}, wantCode: 0, wantOut: []string{"schema is up to date"}, wantOpen: true},
		{name: "up applies", args: []string{"up"}, env: env, fake: &fakeMigrator{applied: []store.Migration{{Version: 2, Name: "add_x"}, {Version: 3, Name: "add_y"}}},
			wantCode: 0, wantOut: []string{"applied 002_add_x.sql", "applied 003_add_y.sql", "2 migration(s) applied"}, wantOpen: true},
		{name: "up fails", args: []string{"up"}, env: env, fake: &fakeMigrator{applyErr: errors.New("boom")}, wantCode: 1, wantErr: "snapd-cli migrate: boom", wantOpen: true},
		{name: "status", args: []string{"status"}, env: env, fake: &fakeMigrator{states: []store.MigrationState{
			{Version: 1, Name: "init", Applied: true, AppliedAt: at, Known: true},
			{Version: 2, Name: "edited", Applied: true, AppliedAt: at, Known: true, Modified: true},
			{Version: 3, Name: "next", Known: true},
			{Version: 4, Name: "future", Applied: true, AppliedAt: at},
		}}, wantCode: 0, wantOut: []string{"VERSION", "001_init.sql", "applied", "2026-12-20T05:00:00Z", "MODIFIED", "pending", "newer than this binary", "1 pending"}, wantOpen: true},
		{name: "status up to date", args: []string{"status"}, env: env, fake: &fakeMigrator{states: []store.MigrationState{{Version: 1, Name: "init", Applied: true, AppliedAt: at, Known: true}}},
			wantCode: 0, wantOut: []string{"0 pending"}, wantOpen: true},
		{name: "status fails", args: []string{"status"}, env: env, fake: &fakeMigrator{statusErr: errors.New("nope")}, wantCode: 1, wantErr: "snapd-cli migrate: nope", wantOpen: true},
		{name: "missing env", args: []string{"up"}, env: map[string]string{}, wantCode: 1, wantErr: "SNAP_DATABASE_URL is required"},
		{name: "open fails", args: []string{"status"}, env: env, openErr: errors.New("dial"), wantCode: 1, wantErr: "snapd-cli migrate: dial", wantOpen: true},
		{name: "help", args: []string{"-h"}, env: env, wantCode: 0, wantErr: "snapd-cli migrate status"},
		{name: "status help", args: []string{"status", "-h"}, env: env, wantCode: 0, wantErr: "snapd-cli migrate status"},
		{name: "unknown subcommand", args: []string{"down"}, env: env, wantCode: 2, wantErr: `unknown migrate subcommand "down"`},
		{name: "extra argument", args: []string{"up", "now"}, env: env, wantCode: 2, wantErr: "unexpected argument"},
		{name: "unknown flag", args: []string{"--bogus"}, env: env, wantCode: 2, wantErr: "bogus"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			opened := false
			open := func(_ context.Context, dsn string) (migrator, error) {
				opened = true
				if dsn != env["SNAP_DATABASE_URL"] {
					t.Errorf("dsn %q", dsn)
				}
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				return tc.fake, nil
			}
			code := runMigrate(t.Context(), tc.args, func(k string) string { return tc.env[k] }, &out, &diag, open)
			if code != tc.wantCode || !strings.Contains(diag.String(), tc.wantErr) {
				t.Fatalf("code=%d diag=%q, want %d containing %q", code, diag.String(), tc.wantCode, tc.wantErr)
			}
			for _, want := range tc.wantOut {
				if !strings.Contains(out.String(), want) {
					t.Errorf("stdout %q missing %q", out.String(), want)
				}
			}
			if opened != tc.wantOpen {
				t.Errorf("opened=%v want %v", opened, tc.wantOpen)
			}
			if tc.fake != nil && opened && tc.openErr == nil && !tc.fake.closed {
				t.Error("migrator not closed")
			}
			if strings.Contains(out.String()+diag.String(), "u:p@") {
				t.Error("database credentials must never be printed")
			}
		})
	}
}

// TestOpenMigratorAndDispatch verifies the production opener and the RunContext route for `migrate`.
//
// Purpose: Covers the real store wiring without a database (invalid DSN fails before dialing).
// Inputs: t (*testing.T) test harness (uses t.Setenv, so not parallel).
// Outputs: None.
func TestOpenMigratorAndDispatch(t *testing.T) {
	if m, err := openMigrator(t.Context(), "postgres://["); err == nil || m != nil {
		t.Fatalf("expected nil migrator and error, got %v, %v", m, err)
	}
	t.Setenv("SNAP_DATABASE_URL", "")
	var out, diag bytes.Buffer
	if code := RunContext(t.Context(), []string{"migrate", "status"}, &out, &diag); code != 1 || !strings.Contains(diag.String(), "SNAP_DATABASE_URL") {
		t.Fatalf("code=%d diag=%q", code, diag.String())
	}
	var help bytes.Buffer
	if code := Run([]string{"help"}, &help, &diag); code != 0 || !strings.Contains(help.String(), "snapd-cli migrate") {
		t.Fatalf("root help must document migrate: %q", help.String())
	}
}
