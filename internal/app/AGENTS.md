# AGENTS.md — `snapd-core/internal/app`

## 1. Folder Purpose
Bootstraps the `snapd` daemon from immutable environment variables (`SNAP_*`), always applies pending versioned PostgreSQL schema migrations before serving (no opt-out; a failed migration aborts startup), initializes the KMS Envelope Vault, syncs filesystem bank presets into PostgreSQL, and manages graceful HTTP listener lifecycle.

## 2. Source Code Standards
- Never accept KMS Master Keys from mutable database columns or HTTP endpoints; only read `SNAP_KMS_*` via injected environment lookup functions (`ConfigFromLookup`).
- Use Go 1.23+ `context.AfterFunc` for clean `http.Server.Shutdown` orchestration and configure explicit `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `IdleTimeout` bounds.
- Document every function with `Purpose:`, `Inputs:`, and `Outputs:`.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** in `app_test.go` using Testcontainers PostgreSQL (`postgres:17-alpine`) and ephemeral `127.0.0.1:0` listeners to test real startup, `/healthz` probes, and clean cancellation shutdown (`> 90%` coverage).
