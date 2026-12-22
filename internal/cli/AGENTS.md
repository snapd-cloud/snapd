# AGENTS.md — `snapd-core/internal/cli`

## 1. Folder Purpose
Implements all command handlers for the single `snapd-cli` binary: `snapd-cli serve` (`serve.go`, boots the daemon via `internal/app` from immutable `SNAP_*` env), `snapd-cli migrate [up|status]` (`migrate.go`, applies or lists versioned schema migrations from `SNAP_DATABASE_URL`), `snapd-cli credentials`, `snapd-cli escrow` (`escrow.go`: Recovery Key keygen, recipient registration, locked bundle export and offline opening; the identity file never leaves the operator's machine), and `snapd-cli preset`, enabling open-source contributors and headless operators to list, inspect, scaffold/add, edit, verify, seed, and export multi-version SNAP BI bank presets.

## 2. Source Code Standards
- Never write directly to `os.Stdout` or `os.Stderr` or call `os.Exit`: accept `(args []string, stdout, stderr io.Writer)` and return an integer exit code (`0` success, `1` operational/validation failure, `2` flag/usage error).
- `RunContext(ctx, ...)` is the binary's dispatcher; `Run` is the context-free wrapper used by tests. Inject the environment lookup and daemon runner into `runServe` so it stays testable without binding ports; inject the database opener into `runMigrate` (the `migrator` interface) so it is tested with an in-memory fake, plus one Testcontainers end-to-end test in `migrate_integration_test.go`. Never print `SNAP_DATABASE_URL` or any credential.
- Use `flag.NewFlagSet(..., flag.ContinueOnError)` with output bound to `stderr`.
- Include `Purpose:`, `Inputs:`, and `Outputs:` comments above every function.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** in `cli_test.go` using `t.TempDir()` and `bytes.Buffer` streams to test every subcommand, flag combination, and negative validation branch to `> 90%` coverage.
