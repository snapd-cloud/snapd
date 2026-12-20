# AGENTS.md — `snapd-core/internal/diagnosis`

## 1. Folder Purpose
Translates inbound SNAP BI verification failures and counterfactual canonicalization probes into safe, human-readable Indonesian diagnosis hints (e.g. missing trailing `/`, expired `X-TIMESTAMP` anti-replay drift, or unminified vs compacted JSON body mismatch) while enforcing **`0 SECRET LOGGED`**.

## 2. Source Code Standards
- **Zero Secret Leakage**: Functions in `diagnosis` must never accept, format, or return `Client Secret` values, `Authorization` tokens, `StringToSign` strings, raw `X-SIGNATURE` bytes, or request JSON payloads.
- Keep reason codes deterministic constants (`TRAILING_SLASH_MISSING`, `TIMESTAMP_OUT_OF_WINDOW`, `INVALID_SIGNATURE`, etc.).
- Document every function with `Purpose:`, `Inputs:`, and `Outputs:`.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)** in `diagnosis_test.go`, including canary assertions verifying that no secret or token strings can ever appear in returned `Result.Hint` strings (`> 90%` coverage).
