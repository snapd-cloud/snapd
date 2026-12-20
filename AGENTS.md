# AGENTS.md — `snapd-core` (Open-Source SNAP BI Cryptographic Engine)

## 1. Folder Purpose
`snapd-core/` is the **public open-source (`Apache-2.0`) repository/folder** of `snapd`, published as [`github.com/snapd-cloud/snapd`](https://github.com/snapd-cloud/snapd) (Go module `github.com/snapd-cloud/snapd`, image `ghcr.io/snapd-cloud/snapd`). It ships **one binary, `snapd`**: `snapd-cli serve` runs the headless Go 1.27 SNAP BI 4-leg cryptographic daemon, `snapd-cli migrate [up|status]` applies or inspects versioned schema migrations (`serve` always applies pending ones first, with no opt-out), and `snapd-cli preset|credentials` is the contributor & operator CLI. It also contains the public Go microservice SDK (`pkg/sdk`), and the community multi-version / multi-payment-method **Bank Preset Catalog** (`presets/banks/`).

> **HARD OPEN-CORE BOUNDARY:** Never place Web Dashboard UI code, commercial billing/entitlement gates, or proprietary Enterprise license verifiers inside `snapd-core/`.

## 2. Source Code & Modern Go Standards
- **Modern Go 1.27 (`use-modern-go`)**: Always consult `JetBrains/go-modern-guidelines` (`~/.agents/skills/use-modern-go/SKILL.md`). Use Go 1.27 stdlib `uuid`, `encoding/json/v2`, `encoding/json/jsontext`, `errors.AsType[T]`, `new(value)`, `wg.Go`, `t.Context()`, `omitzero`, `strings.SplitSeq`, `cmp.Or`, `slices.*`, `maps.*`, and method-aware `http.ServeMux` patterns.
- **Function Documentation Mandate**: **Every** function and method (exported and unexported, production and test) must have a structured Go doc comment directly above it containing `Purpose:`, `Inputs:`, and `Outputs:`. Enforced automatically by [`doc_comments_test.go`](./doc_comments_test.go).
- **Per-Folder `AGENTS.md` Mandate**: Every directory inside `snapd-core/` must contain an `AGENTS.md` documenting folder purpose, coding rules, and TDD standards (enforced by `TestEveryDirectoryHasAGENTSFile`).
- **Cryptographic Invariants**:
  - Never zero-pad, hash, or hex-decode 36-byte ASCII UUID HMAC secrets.
  - Never call `path.Clean()` or strip mandatory trailing slashes `/` on SNAP BI paths.
  - Never `Unmarshal` + `Marshal` JSON payloads during `json_compact_utf8` body hashing.
  - Log zero secrets, zero tokens, zero bodies, and zero signatures (`0 SECRET LOGGED`).

## 3. Test-Driven Development (TDD) & >90% Coverage Mandate
- **Strict TDD (`Red → Green → Refactor`)**: Always write failing unit/integration tests before implementing production logic.
- **Testcontainers PostgreSQL (`> 90%` Coverage)**: SQL and end-to-end engine/HTTP tests must run against real PostgreSQL 17 containers via [`testcontainers-go`](https://testcontainers.com), maintaining **`> 90%`** statement coverage across the repository.
- **CI Gates (`.github/workflows/`)**: Pull requests to `main` / `release` / `release/**` run `go vet` + `go test -race` with a `>= 90%` coverage gate when Go files change, and `snapd-cli preset verify --dir presets/banks` when presets change. Release images are built manually (`release-image.yml`) from the `release` branch and pushed to `ghcr.io`.
- **Remote Heavy Work Only**: Run `go test ./...`, `go build ./...`, and Docker/Testcontainers suites exclusively on a remote VM via `modalbox` — never locally on the laptop.
