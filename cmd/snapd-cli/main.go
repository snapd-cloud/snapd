package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/snapd-cloud/snapd/internal/cli"
)

var exitProcess = os.Exit

// main runs the single `snapd-cli` binary (daemon via `snapd-cli serve`, plus CLI subcommands) and exits with its status.
//
// Purpose: Process entrypoint wiring SIGINT/SIGTERM and os.Args into the testable run wrapper.
// Inputs: None (reads os.Args, OS environment and process signals).
// Outputs: Exits the process with the CLI exit code.
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	exitProcess(code)
}

// run forwards the signal-aware context, arguments and streams to internal/cli.RunContext.
//
// Purpose: Thin testable wrapper so cmd/snapd-cli can be verified without calling os.Exit.
// Inputs: ctx (canceled on SIGINT/SIGTERM), args (CLI arguments without the binary name), stdout, stderr.
// Outputs: Exit status code (0, 1, or 2).
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return cli.RunContext(ctx, args, stdout, stderr)
}
