# AGENTS.md — `snapd-core/.github`

## 1. Folder Purpose
GitHub repository automation for the public `snapd-core` repo: CI workflows under `workflows/` (pull request gates and the manual `ghcr.io` release image build).

## 2. Source Code Standards
- Keep automation declarative YAML; never echo secrets, `SNAP_*` keys, tokens or request bodies into logs or step summaries.
- Grant each job the minimum `permissions:` it needs (default `contents: read`).
- Pass user-controlled values (workflow inputs, PR titles, branch names) through `env:` instead of interpolating `${{ }}` directly into `run:` scripts.

## 3. Test-Driven Development (TDD)
- Workflows enforce the repository's **TDD** gates: `go test -race` with a `>= 90%` coverage floor and `snapd-cli preset verify` golden-vector checks. A change to a gate must keep it at least as strict, and must be exercised on a pull request before merging.
