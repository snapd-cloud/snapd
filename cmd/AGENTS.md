# AGENTS.md — `snapd-core/cmd`

## 1. Folder Purpose
Contains the thin executable entrypoint `cmd/snapd-cli`, the single `snapd-cli` binary: `snapd-cli serve` runs the headless HTTP cryptographic daemon and `snapd-cli preset|credentials` are the contributor and operator CLI.

## 2. Source Code Standards
- Keep `main.go` files minimal (< 50 lines): wire OS signals, `os.Args`, and standard streams into testable packages under `internal/cli` and `internal/app`.
- Never place business logic, SQL queries, or cryptographic primitives directly inside `cmd/`.
- Do not add a second binary: new commands are subcommands of `snapd` in `internal/cli`.
- Every function (`main`, `run`, and tests) must carry `Purpose:`, `Inputs:`, and `Outputs:` doc comments.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)**: extract runnable helper functions accepting injected context / `io.Writer` arguments so `main_test.go` verifies exit codes and error messages without calling `os.Exit` during `go test`.
