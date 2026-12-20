package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/snapd-cloud/snapd/pkg/store"
)

// migrator is the part of store.PostgresStore that `snapd-cli migrate` needs.
type migrator interface {
	ApplyMigrations(ctx context.Context) ([]store.Migration, error)
	MigrationStatus(ctx context.Context) ([]store.MigrationState, error)
	Close()
}

// openMigrator connects to PostgreSQL for `snapd-cli migrate`.
//
// Purpose: Production opener; returns a nil interface (not a typed nil) on failure.
// Inputs: ctx (command context), dsn (SNAP_DATABASE_URL).
// Outputs: Connected migrator, or the connection error.
func openMigrator(ctx context.Context, dsn string) (migrator, error) {
	st, err := store.NewPostgresStore(ctx, dsn)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// runMigrate implements `snapd-cli migrate [up|status]`.
//
// Purpose: Lets operators apply or inspect schema migrations as a separate step (CI job, Helm hook) before rollout.
// `snapd-cli serve` always applies pending migrations itself, so this command is optional, never a way to skip them.
// Inputs: ctx (process context), args (tokens after "migrate"), getenv (environment lookup), stdout, stderr,
// open (database opener, openMigrator in production).
// Outputs: Exit code 0 on success or -h, 1 on configuration/database/migration error, 2 on usage error.
func runMigrate(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer, open func(context.Context, string) (migrator, error)) int {
	sub, rest := "up", args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, rest = args[0], args[1:]
	}
	if sub != "up" && sub != "status" {
		_, _ = fmt.Fprintf(stderr, "unknown migrate subcommand %q\n\n", sub)
		printMigrateUsage(stderr)
		return 2
	}
	fs := flag.NewFlagSet("migrate "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printMigrateUsage(stderr) }
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "snapd-cli migrate: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	dsn := strings.TrimSpace(getenv("SNAP_DATABASE_URL"))
	if dsn == "" {
		_, _ = fmt.Fprintln(stderr, "snapd-cli migrate: SNAP_DATABASE_URL is required")
		return 1
	}
	m, err := open(ctx, dsn)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "snapd-cli migrate: %v\n", err)
		return 1
	}
	defer m.Close()

	if sub == "status" {
		states, err := m.MigrationStatus(ctx)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "snapd-cli migrate: %v\n", err)
			return 1
		}
		printMigrationStatus(stdout, states)
		return 0
	}

	applied, err := m.ApplyMigrations(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "snapd-cli migrate: %v\n", err)
		return 1
	}
	if len(applied) == 0 {
		_, _ = fmt.Fprintln(stdout, "schema is up to date")
		return 0
	}
	for _, mig := range applied {
		_, _ = fmt.Fprintf(stdout, "applied %s\n", mig.File())
	}
	_, _ = fmt.Fprintf(stdout, "%d migration(s) applied\n", len(applied))
	return 0
}

// printMigrationStatus renders the migration table for `snapd-cli migrate status`.
//
// Purpose: Shows which versions are applied, pending, edited after release, or newer than this binary.
// Inputs: w (destination), states (ordered migration states).
// Outputs: Writes a table and a pending-count summary to w.
func printMigrationStatus(w io.Writer, states []store.MigrationState) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "VERSION\tFILE\tSTATUS\tAPPLIED AT")
	pending := 0
	for _, st := range states {
		status := "applied"
		switch {
		case !st.Applied:
			status = "pending"
			pending++
		case st.Modified:
			status = "MODIFIED (file changed after it was applied)"
		case !st.Known:
			status = "applied (newer than this binary)"
		}
		appliedAt := "-"
		if st.Applied {
			appliedAt = st.AppliedAt.UTC().Format(time.RFC3339)
		}
		file := store.Migration{Version: st.Version, Name: st.Name}.File()
		_, _ = fmt.Fprintf(tw, "%03d\t%s\t%s\t%s\n", st.Version, file, status, appliedAt)
	}
	_ = tw.Flush()
	_, _ = fmt.Fprintf(w, "%d pending\n", pending)
}

// printMigrateUsage documents `snapd-cli migrate`.
//
// Purpose: Explains the subcommands and that `snapd-cli serve` migrates automatically.
// Inputs: w (destination writer).
// Outputs: Writes usage text to w.
func printMigrateUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  snapd-cli migrate [up]     apply every pending database migration (all-or-nothing)")
	_, _ = fmt.Fprintln(w, "  snapd-cli migrate status   list applied, pending and modified migrations")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Reads SNAP_DATABASE_URL. `snapd-cli serve` always applies pending migrations before it")
	_, _ = fmt.Fprintln(w, "starts serving; use this command to run them as a separate deploy step.")
}
