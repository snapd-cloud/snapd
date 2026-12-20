# AGENTS.md — `snapd-core/internal`

## 1. Folder Purpose
Houses all private domain, cryptographic, canonicalization, diagnosis, preset catalog, KMS provider, PostgreSQL storage, HTTP transport, daemon bootstrap, and CLI implementation packages of `snapd-core`. Go's compiler enforces that packages inside `internal/` cannot be imported tightly by external downstream microservices (which must use `pkg/sdk` instead).

## 2. Source Code Standards
- Enforce strict unidirectional dependency layering:
  - Leaf domain packages (`crypto`, `canonical`, `diagnosis`) must have **zero** database or HTTP dependencies.
  - `preset` and `provider` depend only on leaf packages.
  - `store` handles PostgreSQL persistence without holding plaintext secrets.
  - `engine` orchestrates `store`, `provider`, `preset`, `canonical`, and `diagnosis`.
  - `transport/httpapi`, `app`, and `cli` sit at the outer boundary.
- Apply `use-modern-go` Go 1.27 idioms and write `Purpose:`, `Inputs:`, and `Outputs:` comments above every function.

## 3. Test-Driven Development (TDD)
- Every subpackage under `internal/` must follow **TDD (`Red → Green → Refactor`)** and maintain `> 90%` statement coverage, verified remotely on `modalbox` with Testcontainers PostgreSQL.
