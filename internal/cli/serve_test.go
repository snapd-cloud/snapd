package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/snapd-cloud/snapd/internal/app"
)

// TestRunServe verifies `snapd-cli serve` exit codes for startup, runtime, usage and clean shutdown paths.
//
// Purpose: Pins the daemon subcommand contract (fail-closed env, no positional args, graceful exit 0) without binding ports.
// Inputs: t (*testing.T) test harness.
// Outputs: None (fails when an exit code or diagnostic differs from the contract).
func TestRunServe(t *testing.T) {
	t.Parallel()

	configured := map[string]string{
		"SNAP_DATABASE_URL":   "postgres://u:p@127.0.0.1:1/db",
		"SNAP_KMS_MASTER_KEY": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	ok := func(context.Context, app.EnvConfig, chan<- string) error { return nil }
	boom := func(context.Context, app.EnvConfig, chan<- string) error { return errors.New("listen failed") }

	cases := []struct {
		name     string
		args     []string
		env      map[string]string
		run      func(context.Context, app.EnvConfig, chan<- string) error
		wantCode int
		wantErr  string
	}{
		{"clean shutdown", nil, configured, ok, 0, ""},
		{"help", []string{"-h"}, configured, ok, 0, "SNAP_DATABASE_URL"},
		{"missing env", nil, map[string]string{}, ok, 1, "snapd-cli serve: startup error"},
		{"runtime error", nil, configured, boom, 1, "snapd-cli serve: runtime error: listen failed"},
		{"positional arg", []string{"extra"}, configured, ok, 2, "unexpected argument"},
		{"unknown flag", []string{"--bogus"}, configured, ok, 2, "bogus"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var diag bytes.Buffer
			code := runServe(t.Context(), tc.args, func(k string) string { return tc.env[k] }, &diag, tc.run)
			if code != tc.wantCode || !strings.Contains(diag.String(), tc.wantErr) {
				t.Fatalf("code=%d diag=%q, want code=%d containing %q", code, diag.String(), tc.wantCode, tc.wantErr)
			}
		})
	}
}

// TestRunContextDispatchesServe verifies the top-level dispatcher routes `serve` to the daemon runner.
//
// Purpose: Ensures `snapd-cli serve` reaches the fail-closed env check through RunContext.
// Inputs: t (*testing.T) test harness (uses t.Setenv, so not parallel).
// Outputs: None.
func TestRunContextDispatchesServe(t *testing.T) {
	t.Setenv("SNAP_DATABASE_URL", "")
	var out, diag bytes.Buffer
	if code := RunContext(t.Context(), []string{"serve"}, &out, &diag); code != 1 || !strings.Contains(diag.String(), "SNAP_DATABASE_URL") {
		t.Fatalf("code=%d diag=%q", code, diag.String())
	}
}
