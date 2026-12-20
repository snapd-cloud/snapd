# AGENTS.md — `snapd-core/cmd/snapd-cli`

## 1. Folder Purpose
Entrypoint for `snapd-cli`, the **single binary** shipped by `snapd-core`:
- `snapd-cli serve` runs the headless SNAP BI cryptographic daemon (runtime `SignOutbound`, `VerifyInbound`, and preset registry REST APIs), configured only by immutable `SNAP_*` environment variables (`snapd-cli serve -h` lists them).
- `snapd-cli preset ...` and `snapd-cli credentials ...` are the contributor and operator CLI for multi-version bank presets (`presets/banks/`) and connection credentials.

The product is named `snapd`; the executable is `snapd-cli`. Never name a binary, package or systemd unit plain `snapd` or `snapctl`: they clash with Canonical's Snap tools (`snapd` / `snapctl`) installed on Ubuntu hosts.

## 2. Source Code Standards
- Keep `main.go` minimal: wire `signal.NotifyContext` (`SIGINT` / `SIGTERM`), `os.Args` and the standard streams into `internal/cli.RunContext`. All dispatch, flag parsing and daemon startup live in `internal/cli` and `internal/app`.
- Never place business logic, SQL, or cryptographic primitives here.
- Document every function with `Purpose:`, `Inputs:`, and `Outputs:` comments.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** in `main_test.go`: verify exit codes through the injectable `exitProcess` hook and the `run` wrapper (`t.Context()`), including the fail-closed `snapd-cli serve` path when `SNAP_DATABASE_URL` is missing.
