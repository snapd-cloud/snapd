package cli_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/snapd-cloud/snapd/internal/cli"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

// runWithDB runs the snapd-cli with SNAP_DATABASE_URL pointing at dsn.
//
// Purpose: Drives `snapd-cli migrate` end to end exactly as an operator would.
// Inputs: t (*testing.T), dsn (database URL), args (CLI tokens).
// Outputs: Exit code, stdout and stderr.
func runWithDB(t *testing.T, dsn string, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("SNAP_DATABASE_URL", dsn)
	var out, diag bytes.Buffer
	code := cli.RunContext(t.Context(), args, &out, &diag)
	return code, out.String(), diag.String()
}

// TestMigrateCommandAgainstPostgres verifies `snapd-cli migrate status|up` against a real PostgreSQL 17 database.
//
// Purpose: End-to-end check that a fresh database reports pending migrations, `up` applies them once, and status reflects it.
// Inputs: t (*testing.T) test harness (uses t.Setenv, so not parallel).
// Outputs: None.
func TestMigrateCommandAgainstPostgres(t *testing.T) {
	ctx := t.Context()
	pg, err := tcpostgres.Run(ctx, "postgres:17-alpine",
		tcpostgres.WithDatabase("snapd_cli"),
		tcpostgres.WithUsername("snapd"),
		tcpostgres.WithPassword("snapd_secret"),
		tcpostgres.BasicWaitStrategies(),
	)
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	t.Cleanup(func() { _ = pg.Terminate(ctx) })
	dsn, err := pg.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}

	if code, out, diag := runWithDB(t, dsn, "migrate", "status"); code != 0 || !strings.Contains(out, "001_init.sql") || !strings.Contains(out, "pending") || strings.Contains(out, "0 pending") {
		t.Fatalf("status before: code=%d out=%q diag=%q", code, out, diag)
	}
	if code, out, diag := runWithDB(t, dsn, "migrate", "up"); code != 0 || !strings.Contains(out, "applied 001_init.sql") {
		t.Fatalf("up: code=%d out=%q diag=%q", code, out, diag)
	}
	if code, out, diag := runWithDB(t, dsn, "migrate"); code != 0 || !strings.Contains(out, "schema is up to date") {
		t.Fatalf("second up: code=%d out=%q diag=%q", code, out, diag)
	}
	code, out, diag := runWithDB(t, dsn, "migrate", "status")
	if code != 0 || !strings.Contains(out, "0 pending") || strings.Contains(out+diag, "snapd_secret") {
		t.Fatalf("status after: code=%d out=%q diag=%q", code, out, diag)
	}
}
