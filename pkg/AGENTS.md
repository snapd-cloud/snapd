# AGENTS.md — `snapd-core/pkg`

## 1. Folder Purpose
Contains public, backward-compatible Go library packages (`pkg/sdk`) safe for external payment, QRIS, Virtual Account, Disbursement, and webhook microservices to import directly.

## 2. Source Code Standards
- Keep public packages dependency-free (Go 1.27 standard library only!) so downstream services never inherit transitive database or container dependencies when importing `github.com/snapd-cloud/snapd/pkg/sdk`.
- Document every exported and unexported function with `Purpose:`, `Inputs:`, and `Outputs:`.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** with `> 90%` unit and integration test coverage verifying wire compatibility against `internal/transport/httpapi`.
