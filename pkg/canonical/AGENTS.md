# AGENTS.md — `snapd-core/internal/canonical`

## 1. Folder Purpose
Implements the 4-leg Bank Indonesia SNAP BI canonicalizer: relative URL validation/slash preservation, HTTP JSON body canonicalization (`json_compact_utf8`, `raw_bytes_unminified`, `json_rfc8785_jcs`), declarative `StringToSign` token assembly, and ISO-8601 `X-TIMESTAMP` anti-replay validation.

## 2. Source Code Standards
- **NEVER call `path.Clean()`**: Preserve trailing slashes `/` verbatim (`preserve_verbatim`) while rejecting `..` / `%2e%2e` path traversal, fragments, whitespace, and scheme/host injection.
- **NEVER `Unmarshal` + `Marshal` payloads**: In `json_compact_utf8`, use Go 1.27 `jsontext.Value.Compact(AllowDuplicateNames(false), AllowInvalidUTF8(false))` so field order and decimal formatting (`175000.00`) remain 100% intact. Use `jsontext.Value.Canonicalize(...)` for `json_rfc8785_jcs`.
- **Zero Script Execution**: Only resolve allowlisted declarative tokens (`CLIENT_KEY`, `TIMESTAMP`, `HTTP_METHOD`, `RELATIVE_URL`, `ACCESS_TOKEN`, `BODY_DIGEST`, `HEADER:<NAME>`).
- Include `Purpose:`, `Inputs:`, and `Outputs:` comments above every function.

## 3. Test-Driven Development (TDD)
- Follow **TDD (`Red → Green → Refactor`)**: every canonicalization change **must** first add unit tests in `canonical_test.go` and pass the mandatory **Nobu Signature Guidance v2.4 §C Golden Test Vector** (`> 90%` coverage).
