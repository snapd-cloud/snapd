package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/snapd-cloud/snapd/internal/app"
)

// runServe implements `snapd-cli serve`, the headless SNAP BI cryptographic daemon.
//
// Purpose: Boots the daemon from immutable SNAP_* environment variables only (Rule #8); serve takes no flags or arguments.
// Inputs: ctx (process lifetime, canceled on SIGINT/SIGTERM), args (tokens after "serve"), getenv (environment lookup),
// stderr (diagnostics), run (daemon runner, app.Run in production).
// Outputs: Exit code 0 on clean shutdown or -h, 1 on startup/runtime error, 2 on usage error.
func runServe(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer, run func(context.Context, app.EnvConfig, chan<- string) error) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printServeUsage(stderr) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "snapd-cli serve: unexpected argument %q (configuration comes from SNAP_* environment variables)\n", fs.Arg(0))
		return 2
	}
	cfg, err := app.ConfigFromLookup(getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "snapd-cli serve: startup error: %v\n", err)
		return 1
	}
	if err := run(ctx, cfg, nil); err != nil {
		_, _ = fmt.Fprintf(stderr, "snapd-cli serve: runtime error: %v\n", err)
		return 1
	}
	return 0
}

// printServeUsage documents the immutable environment variables read by `snapd-cli serve`.
//
// Purpose: Lets operators discover daemon configuration without reading source code.
// Inputs: w (destination writer).
// Outputs: Writes usage text to w.
func printServeUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: snapd-cli serve")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Runs the headless snapd daemon. Before serving it applies every pending database")
	_, _ = fmt.Fprintln(w, "migration and refuses to start if any migration fails (see `snapd-cli migrate -h`).")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Configuration is read only from environment variables:")
	_, _ = fmt.Fprintln(w, "  SNAP_DATABASE_URL    PostgreSQL DSN (required)")
	_, _ = fmt.Fprintln(w, "  SNAP_KMS_MASTER_KEY  32-byte KEK, 64-char hex or base64 (required unless SNAP_KMS_PROVIDER=aws-kms)")
	_, _ = fmt.Fprintln(w, "  SNAP_KMS_PROVIDER    local-vault (default) or aws-kms")
	_, _ = fmt.Fprintln(w, "  SNAP_KMS_KEY_ID      KEK identifier (default snapd-kek-v1)")
	_, _ = fmt.Fprintln(w, "  SNAP_PRESETS_DIR     bank preset catalog directory (default presets/banks)")
	_, _ = fmt.Fprintln(w, "  SNAP_HTTP_ADDR       listen address (default :8080)")
	_, _ = fmt.Fprintln(w, "  SNAP_ADMIN_TOKEN     bearer token for admin endpoints")
	_, _ = fmt.Fprintln(w, "  SNAP_ROTATION_GRACE_HOURS_SANDBOX     default rotation grace window, 0-720 hours (default 24)")
	_, _ = fmt.Fprintln(w, "  SNAP_ROTATION_GRACE_HOURS_PRODUCTION  default rotation grace window, 0-720 hours (default 24)")
}
