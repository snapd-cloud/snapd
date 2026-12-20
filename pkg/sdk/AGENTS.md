# AGENTS.md — `snapd-core/pkg/sdk`

## 1. Folder Purpose
Public Go Client SDK (`sdk.Client`) used by downstream microservices to call `SignOutbound`, and `VerifyInbound` using only a connection alias (`"nobu-qris"`) and `SNAP_API_KEY` (`snap_test_...` for Sandbox, `snap_live_...` for Production — zero code changes at Go-Live).

## 2. Source Code Standards
- Never ask callers to pass `"environment"`, `"clientId"`, or `"clientSecret"` in SDK methods; `snapd` resolves environment and credentials automatically from the Bearer `SNAP_API_KEY`.
- Return typed `*APIError` wrapped with `ErrAPI` so callers can inspect status/error codes cleanly via Go 1.26+ `errors.AsType[*sdk.APIError](err)`.
- Document every function and method with `Purpose:`, `Inputs:`, and `Outputs:`.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** in `client_test.go` covering success decoding, timeout/context propagation, constructor validation, and typed HTTP error handling (`> 90%` coverage).
