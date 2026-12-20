# AGENTS.md — `snapd-core/.github/workflows`

## 1. Folder Purpose
- `ci.yml`: runs on pull requests into `main`, `release` and `release/**`. A `changes` job (`dorny/paths-filter`) decides what runs: `go-test` (`go vet`, `go test -race` with Testcontainers PostgreSQL, `>= 90%` coverage gate) when `*.go`, `go.mod` or `go.sum` change; `presets` (`snapd-cli preset verify --dir presets/banks`) when `presets/**` changes. `ci-ok` ("CI result") is the single required status check for branch protection.
- `release-image.yml`: manual `workflow_dispatch` with a `version` input (SemVer). `prepare` validates it, pins the current `release` branch commit (every later job checks out that SHA) and refuses an existing `v<version>` tag. `test` re-runs vet, race tests and preset verification. `build` refuses to overwrite an existing image tag, then builds the multi-arch (`linux/amd64`, `linux/arm64`) image (Go cross-compiled natively via `--platform=$BUILDPLATFORM`, no compiler under QEMU) and pushes `ghcr.io/<owner>/<repo>:<version>`, `:<major>.<minor>` and `:latest` (stable only). `publish` cross-compiles `snapd` for linux/darwin/windows × amd64/arm64, smoke-tests the linux/amd64 binary, and creates tag `v<version>` plus a GitHub Release with the archives, `checksums.txt`, the image digest and generated notes (pre-releases are marked as such).

## 2. Source Code Standards
- Least-privilege `permissions:` per job; only `build` gets `packages: write` and only `publish` gets `contents: write`.
- Never interpolate `${{ inputs.* }}` directly inside `run:`; route through `env:` to prevent script injection.
- Pin third-party actions to a major version (or commit SHA) and keep the Go version sourced from `go.mod` (`go-version-file`).

## 3. Test-Driven Development (TDD)
- These workflows are the remote **TDD** gate: the same commands must pass locally on a remote VM (`make coverage`, `make verify-presets`) before a pull request is opened. Releases never skip tests.
