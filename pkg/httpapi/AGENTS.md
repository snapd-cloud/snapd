# AGENTS.md — `snapd-core/internal/transport/httpapi`

## 1. Folder Purpose
Implements the REST HTTP API for `snapd-core` using Go 1.27 standard-library method-and-wildcard `http.ServeMux` routing (`POST /v1/sign/outbound`, `POST /v1/verify/inbound`, `/v1/presets`, `/v1/connections`, `/v1/credentials` (shared bank credentials: configure, rotate, versions, usage, retire, extend, grace policy, handoff, public key, and our next RSA key at `next-rsa-key`: prepared first, activated by a rotation once the partner installed its public key), `/v1/app-keys`, `/v1/activity-logs`, `/v1/health`, and `/healthz`).

## 2. Source Code Standards
- Use `http.ServeMux` patterns (`"GET /v1/presets/{slug}/{paymentMethod}/{version}"`, `r.PathValue(...)`) and Go 1.27 `encoding/json/v2` without third-party HTTP framework bloat.
- Enforce bounded request reading (`io.LimitReader`) on every handler and constant-time comparison (`subtle.ConstantTimeCompare`) on `SNAP_ADMIN_TOKEN`.
- `/healthz` is public: it returns only `{"status":"ok"}` or a generic 503. Provider names, key IDs and failure causes belong in the admin-only `/v1/health`.
- Map domain errors strictly to PRD §9.3 HTTP status codes (`400`, `401`, `403`, `404`, `409`, `503`).
- Document every function and handler with `Purpose:`, `Inputs:`, and `Outputs:`.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** in `server_test.go` using `httptest.Server` wired to a real **Testcontainers** PostgreSQL 17 instance (`> 90%` coverage).
