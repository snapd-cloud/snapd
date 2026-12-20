package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestRunVersion verifies the `cmd/snapd-cli` wrapper forwards arguments and streams to internal/cli.
//
// Purpose: Ensures `snapd-cli version` exits 0 and names the binary.
// Inputs: t (*testing.T) test harness.
// Outputs: None.
func TestRunVersion(t *testing.T) {
	t.Parallel()

	var out, diag bytes.Buffer
	if code := run(t.Context(), []string{"version"}, &out, &diag); code != 0 || !strings.HasPrefix(out.String(), "snapd-cli ") {
		t.Fatalf("code=%d out=%q diag=%q", code, out.String(), diag.String())
	}
}

// TestRunServeMissingEnv verifies `snapd-cli serve` fails closed when immutable SNAP_* env vars are absent.
//
// Purpose: Covers the daemon path of the single binary without binding ports.
// Inputs: t (*testing.T) test harness (uses t.Setenv, so not parallel).
// Outputs: None.
func TestRunServeMissingEnv(t *testing.T) {
	t.Setenv("SNAP_DATABASE_URL", "")
	var out, diag bytes.Buffer
	if code := run(t.Context(), []string{"serve"}, &out, &diag); code != 1 || !strings.Contains(diag.String(), "SNAP_DATABASE_URL") {
		t.Fatalf("code=%d diag=%q", code, diag.String())
	}
}

// TestMainExit verifies main reports the CLI status through the injectable exit hook.
//
// Purpose: Exercises process wiring (signals, os.Args) without terminating the test binary.
// Inputs: t (*testing.T) test harness (mutates globals, so not parallel).
// Outputs: None.
func TestMainExit(t *testing.T) {
	prevExit, prevArgs := exitProcess, os.Args
	t.Cleanup(func() { exitProcess, os.Args = prevExit, prevArgs })
	os.Args = []string{"snapd-cli", "version"}
	code := -1
	exitProcess = func(n int) { code = n }
	main()
	if code != 0 {
		t.Fatalf("status %d", code)
	}
}
