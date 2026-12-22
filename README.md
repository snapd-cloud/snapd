<div align="center">

# snapd

**Open-source crypto daemon and KMS vault for Bank Indonesia SNAP BI integrations.**

Sign and verify all four SNAP BI legs (B2B token and service, outbound and inbound) without private keys or client secrets ever touching your application servers.

[![CI](https://github.com/snapd-cloud/snapd/actions/workflows/ci.yml/badge.svg)](https://github.com/snapd-cloud/snapd/actions/workflows/ci.yml)
[![Release image](https://github.com/snapd-cloud/snapd/actions/workflows/release-image.yml/badge.svg)](https://github.com/snapd-cloud/snapd/actions/workflows/release-image.yml)
[![Coverage gate](https://img.shields.io/badge/coverage%20gate-%E2%89%A590%25-brightgreen)](./.github/workflows/ci.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/snapd-cloud/snapd)](./go.mod)
[![Go Report Card](https://goreportcard.com/badge/github.com/snapd-cloud/snapd)](https://goreportcard.com/report/github.com/snapd-cloud/snapd)
[![Container](https://img.shields.io/badge/ghcr.io-snapd-2496ED?logo=docker&logoColor=white)](https://github.com/snapd-cloud/snapd/pkgs/container/snapd)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

[Quick start](#quick-start) · [Configuration](#configuration) · [CLI](#cli-snapd) · [API](#runtime-api) · [Contributing](#contributing)

</div>

---

## What is snapd?

[SNAP BI](https://www.bi.go.id/id/layanan/standar/snap/default.aspx) (Standar Nasional Open API Pembayaran) is **bidirectional**. When you integrate with an Indonesian bank (QRIS MPM, Virtual Account, Disbursement, Account Inquiry, Direct Debit, E-Money), you call the bank *and* the bank calls you, and every leg has its own signature scheme:

| Leg | Direction | Example path | Algorithm | Key material held by snapd |
|---|---|---|---|---|
| 1 | Us → Bank | `POST /v2.0/access-token/b2b/` | RSA-SHA256 (PKCS#1 v1.5) | Our RSA private key (generated, non-exportable) |
| 2 | Us → Bank | `POST /v1.2/qr/qr-mpm-generate/` | HMAC-SHA512 | Client secret issued by the bank |
| 3 | Bank → Us | `POST /v2.0/access-token/b2b/` | RSA-SHA256 (PKCS#1 v1.5) | Bank's RSA public key |
| 4 | Bank → Us | `POST /v1.0/qr/qr-mpm-notify/` | HMAC-SHA512 | Callback secret we issued to the bank |

**snapd** runs next to your services, keeps all of that key material sealed with AES-256-GCM envelope encryption (local KEK or AWS KMS), and returns ready-to-send `{ url, headers }`. Your application only holds a `SNAP_API_KEY`.

snapd never moves funds, never stores transaction ledgers, and never logs secrets, tokens, bodies or signatures.

## Features

- **All four SNAP BI legs**: RSA-SHA256 B2B signing and verification, HMAC-SHA512 service signing and constant-time callback verification.
- **Handles real Indonesian bank quirks**:
  - 36-byte ASCII UUID secrets are used verbatim: never zero-padded, hashed or hex-decoded. snapd passes the official Nobu Signature Guidance v2.4 §C golden vector.
  - Trailing slashes are preserved (`/v1.2/qr/qr-mpm-query/`), and `../` traversal is rejected.
  - Bodies are never re-marshalled. Supported modes: `json_compact_utf8` (default), `raw_bytes_unminified` and `json_rfc8785_jcs`.
- **Declarative bank presets** (`snapd.cloud/v1`): many payment methods per bank and many versions per method. Every preset carries provenance metadata and golden test vectors. There are no scripts and no `eval`.
- **Sandbox → production with zero code changes**: a `snap_test_...` key resolves sandbox credentials and the sandbox base URL, and a `snap_live_...` key resolves production.
- **Zero-downtime key rotation**, with a 24-hour verify-only grace period.
- **Human-readable mismatch diagnosis** when an inbound signature fails, without logging secrets.
- **One small static binary, `snapd`**: it is both the daemon (`snapd-cli serve`) and the CLI (`snapd-cli preset`, `snapd-cli credentials`).

## Quick start

### Option 1: `docker pull` from ghcr.io

The fastest way to run snapd: pull the published image and start it next to PostgreSQL. Images are multi-arch (`linux/amd64`, `linux/arm64`), so the same command works on x86 servers, AWS Graviton and Apple Silicon.

```bash
docker pull ghcr.io/snapd-cloud/snapd:0.1.0
docker run --rm ghcr.io/snapd-cloud/snapd:0.1.0 version        # → snapd-cli 0.1.0
```

Start PostgreSQL and snapd on one Docker network. Generate the secrets once and keep them in your secret manager: losing `SNAP_KMS_MASTER_KEY` means losing every key sealed with it.

```bash
export POSTGRES_PASSWORD="$(openssl rand -hex 16)"
export SNAP_KMS_MASTER_KEY="$(openssl rand -hex 32)"   # 32-byte key-encryption key
export SNAP_ADMIN_TOKEN="$(openssl rand -hex 32)"
export SNAP_DATABASE_URL="postgres://snapd:${POSTGRES_PASSWORD}@snapd-postgres:5432/snapd?sslmode=disable"

docker network create snapd
docker run -d --name snapd-postgres --network snapd \
  -e POSTGRES_DB=snapd -e POSTGRES_USER=snapd -e POSTGRES_PASSWORD \
  -v snapd-pgdata:/var/lib/postgresql/data \
  postgres:17-alpine
until docker exec snapd-postgres pg_isready -U snapd -d snapd; do sleep 1; done

# The image runs `snapd-cli serve` by default and applies database migrations before it listens.
docker run -d --name snapd --network snapd -p 8080:8080 \
  -e SNAP_DATABASE_URL -e SNAP_KMS_MASTER_KEY -e SNAP_ADMIN_TOKEN \
  ghcr.io/snapd-cloud/snapd:0.1.0

curl -s http://localhost:8080/healthz
# {"status":"ok"}
```

`-e NAME` without a value passes the variable from your shell, so secrets stay out of your shell history and `docker inspect` output of the command line. Replace `0.1.0` with the version you want from the [Releases page](https://github.com/snapd-cloud/snapd/releases), or use `:0.1` to follow patch releases.

The same image runs every CLI command:

```bash
docker run --rm ghcr.io/snapd-cloud/snapd:0.1.0 preset list
docker run --rm --network snapd -e SNAP_DATABASE_URL ghcr.io/snapd-cloud/snapd:0.1.0 migrate status
```

To upgrade, pull the new tag and recreate the `snapd` container. Pending migrations run automatically on start.

### Option 2: Docker Compose (from source)

```bash
git clone https://github.com/snapd-cloud/snapd.git
cd snapd
docker compose up --build
```

This starts PostgreSQL 17 and snapd on `http://localhost:8080`:

```bash
curl -s http://localhost:8080/healthz
```

> The bundled `docker-compose.yml` uses a **development** master key and admin token. Replace `SNAP_KMS_MASTER_KEY` and `SNAP_ADMIN_TOKEN` before using it anywhere else.

### Option 3: Docker Compose with the ghcr.io image

Images are published to `ghcr.io/snapd-cloud/snapd` for `linux/amd64` and `linux/arm64`. Each release is tagged `<version>` and `<major>.<minor>`, and stable releases are also tagged `latest`.

```yaml
# compose.yaml
services:
  postgres:
    image: postgres:17-alpine
    environment:
      POSTGRES_DB: snapd
      POSTGRES_USER: snapd
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U snapd -d snapd"]
      interval: 5s
      retries: 10

  snapd:
    image: ghcr.io/snapd-cloud/snapd:latest   # pin a version in production, e.g. :1.2.0
    command: ["serve"]
    depends_on:
      postgres:
        condition: service_healthy
    environment:
      SNAP_DATABASE_URL: postgres://snapd:${POSTGRES_PASSWORD}@postgres:5432/snapd?sslmode=disable
      SNAP_KMS_PROVIDER: local-vault
      SNAP_KMS_KEY_ID: snapd-kek-v1
      SNAP_KMS_MASTER_KEY: ${SNAP_KMS_MASTER_KEY:?set SNAP_KMS_MASTER_KEY}
      SNAP_ADMIN_TOKEN: ${SNAP_ADMIN_TOKEN:?set SNAP_ADMIN_TOKEN}
    ports:
      - "8080:8080"
```

```bash
export POSTGRES_PASSWORD="$(openssl rand -hex 16)"
export SNAP_KMS_MASTER_KEY="$(openssl rand -hex 32)"   # 32-byte KEK, keep it in your secret manager
export SNAP_ADMIN_TOKEN="$(openssl rand -hex 32)"
docker compose up -d
```

The same image also runs the CLI:

```bash
docker run --rm ghcr.io/snapd-cloud/snapd:latest version
docker run --rm ghcr.io/snapd-cloud/snapd:latest preset list
```

### Option 4: Download a binary

Every release on the [Releases page](https://github.com/snapd-cloud/snapd/releases) ships `snapd-cli` for Linux, macOS and Windows on `amd64` and `arm64`, with a `checksums.txt`:

```bash
VERSION=0.1.0 OS=linux ARCH=amd64   # OS: linux | darwin, ARCH: amd64 | arm64 (Windows: download the .zip)
curl -fsSLO "https://github.com/snapd-cloud/snapd/releases/download/v${VERSION}/snapd-cli_${VERSION}_${OS}_${ARCH}.tar.gz"
curl -fsSL "https://github.com/snapd-cloud/snapd/releases/download/v${VERSION}/checksums.txt" | sha256sum -c --ignore-missing   # macOS: shasum -a 256 -c --ignore-missing
tar -xzf "snapd-cli_${VERSION}_${OS}_${ARCH}.tar.gz" && "./snapd-cli_${VERSION}_${OS}_${ARCH}/snapd-cli" version
```

### Option 5: Build from source

Requires Go 1.27+.

```bash
make build VERSION=dev        # → bin/snapd-cli
./bin/snapd-cli version
SNAP_DATABASE_URL=postgres://... SNAP_KMS_MASTER_KEY=... ./bin/snapd-cli serve
```

## Configuration

`snapd-cli serve` reads its configuration **only** from environment variables, so the KMS settings are fixed at deploy time and cannot be changed through the API. Run `snapd-cli serve -h` to list them.

| Variable | Required | Default | Description |
|---|---|---|---|
| `SNAP_DATABASE_URL` | yes | | PostgreSQL DSN |
| `SNAP_KMS_MASTER_KEY` | yes¹ | | 32-byte key-encryption key (64-char hex or base64) |
| `SNAP_KMS_PROVIDER` | | `local-vault` | `local-vault` or `aws-kms` |
| `SNAP_KMS_KEY_ID` | | `snapd-kek-v1` | KEK identifier |
| `SNAP_PRESETS_DIR` | | `presets/banks` (`/app/presets/banks` in the image) | Bank preset catalog |
| `SNAP_HTTP_ADDR` | | `:8080` | Listen address |
| `SNAP_ADMIN_TOKEN` | | | Bearer token for admin routes (always required for credential routes) |
| `SNAP_ROTATION_GRACE_HOURS_SANDBOX` | | `24` | Default grace window (0-720 h) for Sandbox rotations of credentials without an override |
| `SNAP_ROTATION_GRACE_HOURS_PRODUCTION` | | `24` | Same for Production |
| `SNAP_ESCROW_KEK` | | | Local 32-byte escrow key (hex or base64), kept apart from `SNAP_KMS_MASTER_KEY`. Set it, or `SNAP_ESCROW_KMS_KEY_ID`, together with `SNAP_BUNDLE_SIGNING_KEY` or `SNAP_BUNDLE_SIGNING_KMS_KEY_ID` to enable escrow |
| `SNAP_ESCROW_KMS_KEY_ID` | | | AWS KMS key (id, ARN or alias) that wraps escrow items instead of `SNAP_ESCROW_KEK`. Must differ from `SNAP_KMS_KEY_ID`; uses the same `AWS_*` / `SNAP_AWS_KMS_ENDPOINT` settings. The daemon probes it at startup and refuses to start if it cannot wrap |
| `SNAP_BUNDLE_SIGNING_KEY` | | | 32-byte Ed25519 seed (hex or base64) that signs export bundle manifests |
| `SNAP_BUNDLE_SIGNING_KMS_KEY_ID` | | | AWS KMS Ed25519 key (`ECC_NIST_EDWARDS25519`, `SIGN_VERIFY`) that signs manifests instead of `SNAP_BUNDLE_SIGNING_KEY`, so the signing key never leaves KMS. Must differ from `SNAP_KMS_KEY_ID`; probed at startup |

¹ Not needed when `SNAP_KMS_PROVIDER=aws-kms`. The standard AWS SDK environment is used instead.

### Escrow and locked exports (optional)

Without escrow, private keys and HMAC secrets can never leave snapd. With escrow you can still move a credential to another KMS, HSM or host, without involving the bank:

1. Create a **Recovery Key** offline with `snapd-cli escrow keygen --out recovery.key` and register only its public recipient with `snapd-cli escrow set-recipient --recipient age1...`. snapd never receives the identity file.
2. From then on every Client Secret and Callback Secret, and every RSA key generated with `"escrowOutboundRsa": true`, is sealed to the Recovery Key the moment it enters snapd (age X25519), then wrapped again under the escrow key: `SNAP_ESCROW_KEK`, or a dedicated AWS KMS key named by `SNAP_ESCROW_KMS_KEY_ID` so the escrow key never exists outside KMS. RSA keys generated without it stay non-exportable for their whole life.
3. `snapd-cli escrow export --credential NAME --env ENV --out bundle.snapd.tar` returns a signed bundle (`snapd.cloud/bundle/v1`): a manifest you can read, plus one age-encrypted file per item. Nothing in it is readable without the Recovery Key.
4. `snapd-cli escrow open --bundle bundle.snapd.tar --identity recovery.key --signing-key BASE64 --out ./opened` checks the signature and every digest, then decrypts the files. Import them and delete the directory.

`GET /v1/escrow` shows the recipient, the bundle signing public key and how many secrets of each credential environment are sealed. Retired versions are never exported. The hosted dashboard adds custodians with passkeys, quorum opening and Maker-Checker approval on top of the same format.

### Database migrations

The schema is versioned. Every release embeds its migrations (`pkg/store/migrations/NNN_name.sql`) and records the applied ones, with a SHA-256 checksum, in the `snapd_schema_migrations` table.

- **`snapd-cli serve` always migrates before it serves traffic.** There is no switch to skip this: if a release needs a migration, it gets it, and if a migration fails the daemon refuses to start and the database is left exactly as it was (all pending migrations of a release run in one transaction).
- Replicas that start at the same time wait on a PostgreSQL advisory lock, so each migration runs once.
- An older binary keeps starting against a database migrated by a newer release, which keeps rolling updates and rollbacks safe.
- Startup is refused if a migration that was already applied has been edited.

To migrate as a separate deploy step (a CI job, a Kubernetes `Job` or Helm hook) or to inspect the schema:

```bash
docker run --rm -e SNAP_DATABASE_URL=postgres://... ghcr.io/snapd-cloud/snapd:<version> migrate          # apply pending
docker run --rm -e SNAP_DATABASE_URL=postgres://... ghcr.io/snapd-cloud/snapd:<version> migrate status   # list versions
```

## CLI: `snapd-cli`

```text
snapd-cli version
snapd-cli serve                                   # run the daemon (applies pending migrations first)
snapd-cli migrate        [up|status]              # apply or inspect database migrations
snapd-cli preset list    [--bank slug] [--payment-method pm] [--status status] [--json]
snapd-cli preset get     --bank slug --payment-method pm --version ver
snapd-cli preset add     (--from file.yaml | --bank-name ... --slug ... --payment-method ... --version ...)
snapd-cli preset edit    --slug ... --payment-method ... --version ... --latest-changes ...
snapd-cli preset verify  [--dir presets/banks] [--from file.yaml]
snapd-cli preset export  --from file.yaml
snapd-cli preset seed    [--dir presets/banks]
snapd-cli credentials list | show --credential NAME
snapd-cli credentials generate|get --credential NAME --env sandbox|production
snapd-cli credentials rotate   --credential NAME --env ENV --file rotate.json|-
snapd-cli credentials versions|usage --credential NAME --env ENV [--window-hours 6]
snapd-cli credentials retire   --credential NAME --env ENV --version N --reason TEXT
snapd-cli credentials extend   --credential NAME --env ENV --version N --hours H
snapd-cli credentials grace    --credential NAME --env ENV (--hours H | --default)
snapd-cli escrow keygen        --out IDENTITY_FILE
snapd-cli escrow status | set-recipient --recipient age1...
snapd-cli escrow export        --credential NAME --env ENV [--version N] [--bundle-id ID] --out FILE
snapd-cli escrow open          --bundle FILE --identity IDENTITY_FILE --signing-key BASE64 --out DIR
```

Exit codes: `0` for success, `1` for a runtime or validation error, `2` for a usage error.

## Runtime API

| Method & path | Purpose |
|---|---|
| `POST /v1/sign/outbound` | Sign legs 1 and 2. Returns `{ url, headers }` ready to send to the bank |
| `POST /v1/verify/inbound` | Verify legs 3 and 4 (bank token requests and callbacks) |
| `GET /v1/presets`, `GET /v1/presets/{slug}/{paymentMethod}/{version}` | Browse the preset catalog |
| `POST /v1/credentials`, `PUT /v1/credentials/{name}/env/{environment}` | Create a bank credential and configure its sandbox or production keys |
| `POST /v1/connections` | Create a connection (bank + payment method + preset version) on a credential |
| `POST /v1/connections/{alias}/env/production/activate` | Turn production on for one connection once the bank approves that service |
| `POST /v1/credentials/{name}/env/{environment}/rotate` | Rotate any set of components in one new version, with a grace window |
| `POST /v1/credentials/{name}/env/{environment}/versions/{version}/retire` | End a grace window early |
| `POST /v1/app-keys` | Issue `snap_test_...` or `snap_live_...` application keys |
| `GET /healthz` | Public readiness probe. Returns only `{"status":"ok"}`, or 503 when the database or KMS check fails |
| `GET /v1/health` | Admin: database, KMS provider and master key ID, or the cause of a failed check |

The connection's pinned preset selects the leg from the HTTP method (default `POST`) and the bank path. For example, to request B2B token signing for Nobu QRIS MPM 1.4.5:

```json
{"connection":"nobu-qris","method":"POST","path":"/v2.0/access-token/b2b/"}
```

For service signing, call the same endpoint with the service path, the bank-issued `accessToken`, and the original request `body`. Omit those fields and `headers` for B2B.

From Go, use the SDK in [`pkg/sdk`](./pkg/sdk):

```go
client, err := sdk.NewClient(sdk.Config{BaseURL: "http://snapd:8080", APIKey: os.Getenv("SNAP_API_KEY")})
if err != nil {
	return err
}
signed, err := client.SignOutbound(ctx, "nobu-qris", sdk.SignOutboundInput{
	Method: "POST",
	Path:   "/v2.0/access-token/b2b/",
})
// signed.URL + signed.Headers are ready to send to the bank
```

### Bank credentials and connections

A **bank credential** holds the keys for all 4 legs: the bank's X-CLIENT-KEY, Client Secret and `.pem`, plus our RSA key and callback secret. A **connection** is one service (bank + payment method + preset version) and points at one credential, so several services of the same bank share one set of keys:

```bash
curl -X POST $SNAP_BASE_URL/v1/credentials -d '{"name":"nobu","bankSlug":"nobu"}'
curl -X POST $SNAP_BASE_URL/v1/connections -d '{"alias":"nobu-qris","bankSlug":"nobu","paymentMethod":"qris-mpm","presetVersion":"1.4.5","credential":"nobu"}'
curl -X POST $SNAP_BASE_URL/v1/connections -d '{"alias":"nobu-emoney","bankSlug":"nobu","paymentMethod":"emoney-inquiry","presetVersion":"2.4.0","credential":"nobu"}'
curl -X PUT  $SNAP_BASE_URL/v1/credentials/nobu/env/sandbox -d '{"outboundBaseUrl":"https://sandbox.bank","outboundClientKey":"...","outboundClientSecret":"...","generateOutboundRsa":true}'
```

(Admin calls need `Authorization: Bearer $SNAP_ADMIN_TOKEN`.) Without `credential`, `POST /v1/connections` creates a credential named after the alias. Configuring Sandbox turns it on for every connection of the credential; Production is turned on per connection with `POST /v1/connections/{alias}/env/production/activate`. A connection can call another host with `PUT /v1/connections/{alias}/env/{environment}/base-url`.

**Rotation.** `POST /v1/credentials/{name}/env/{environment}/rotate` replaces any combination of components (X-CLIENT-KEY, Client Secret, bank `.pem`, our RSA key, callback secret, partner IDs) in one new version. The previous version stays `VERIFY_ONLY` for the grace window: inbound signatures are checked against the new version first, then the old one, whether or not X-CLIENT-KEY changed. Outbound signing uses the new version at once.

**Grace window.** Resolved in this order, capped at 720 hours (30 days): `graceHours` on the rotation request, the credential's override (`PUT /v1/credentials/{name}/env/{environment}/grace-policy`), then the daemon default `SNAP_ROTATION_GRACE_HOURS_SANDBOX` / `SNAP_ROTATION_GRACE_HOURS_PRODUCTION` (default 24). `GET .../usage` shows how many calls still match each version; `POST .../versions/{version}/retire` (reason required) ends a window early and `.../extend` moves it later.

### Exchanging credentials with a bank

After creating a credential, generate the material you hand to the bank. Set `SNAP_ADMIN_TOKEN`, and set `SNAP_BASE_URL` to the HTTPS snapd origin (default `http://localhost:8080`). Never capture the output in CI logs.

```bash
# Run once and send stdout to your secure handoff process: the callback secret is shown only once.
snapd-cli credentials generate --credential nobu --env sandbox

# Later, read only the public metadata (client key, public PEM, fingerprint).
snapd-cli credentials get --credential nobu --env sandbox
```

Use `--client-key=false`, `--client-secret=false` or `--rsa=false` to skip components that already exist. If any requested component already exists, the whole issuance is aborted (`409`). A lost secret can only be replaced by rotation (`snapd-cli credentials rotate`). Repeat this onboarding separately for production.

## Performance

Measured with the Nobu QRIS MPM 1.4.5 preset and the local vault (`SNAP_KMS_PROVIDER=local-vault`). Every request was a real, valid SNAP request: fresh `X-TIMESTAMP`, correctly signed, and a verification only counted when it returned `"valid": true`. All rows come from the same machine. Leg 1 was measured with and without RSA signature reuse (below) side by side; legs 2–4 do not use RSA signing, so reuse does not affect them.

| Endpoint | Leg | Crypto | 1 concurrent<br>p50 / p99 | 16 concurrent<br>req/s · p99 | 64 concurrent<br>req/s · p99 |
|---|---|---|---|---|---|
| `POST /v1/sign/outbound` | 1: B2B access token, a new timestamp on every request | RSA-2048 sign | 1.77 / 2.57 ms | 2,815 · 15.4 ms | **2,926** · 68.2 ms |
| `POST /v1/sign/outbound` | 1: B2B access token, timestamp set by snapd (many requests in the same second) | RSA-2048 sign, reused | 0.45 / 0.71 ms | 15,151 · 2.8 ms | **20,028** · 17.7 ms |
| `POST /v1/sign/outbound` | 2: service (`qr-mpm-generate`) | HMAC-SHA512 | 0.46 / 0.68 ms | 14,107 · 3.4 ms | **18,304** · 18.9 ms |
| `POST /v1/verify/inbound` | 3: bank B2B token request | RSA-2048 verify | 0.48 / 0.69 ms | 14,122 · 3.6 ms | **17,511** · 17.8 ms |
| `POST /v1/verify/inbound` | 4: callback (`qr-mpm-notify`) | HMAC-SHA512 | 0.46 / 0.70 ms | 14,343 · 3.3 ms | **18,854** · 17.8 ms |

What a request includes: `SNAP_API_KEY` authentication, connection, preset and key lookup (cached for 2 seconds), KMS envelope unwrap, signing or verification, and an audit event that is **committed to PostgreSQL before the response is sent** (group-committed across 8 parallel lanes). No run had an error.

- **Setup:** one 8 vCPU / 32 GB AMD EPYC VM (Linux x86_64). snapd was pinned to 4 vCPU, PostgreSQL 17 to 2 vCPU and the load generator to the remaining 2 vCPU (`--cpuset-cpus` / `taskset`), talking over loopback HTTP/1.1 keep-alive. Each cell is 30 s after a 5 s warm-up, closed loop.
- **Reading it:** HMAC legs and RSA verification stay under 1 ms at p50 on an idle server and reach ~18,000 req/s (over 1 million signatures per minute) on 4 vCPU. RSA-2048 *signing* (leg 1) is bound by private-key math at ~2,900 req/s when every request needs a new signature.
- **RSA signature reuse:** RSA PKCS#1 v1.5 is deterministic and the leg 1 StringToSign is `CLIENT_KEY|TIMESTAMP` with one-second resolution, so identical requests in the same second get the same signature. snapd computes it once and shares it for 2 seconds (concurrent requests wait for the one computation). It keeps **signatures only**, which are public anyway; a rotated key has a new version and never reuses an old signature. Gains need many leg 1 requests per connection per second, e.g. workers that start together; B2B tokens are usually cached by the caller for their lifetime (often 15 minutes).
- **Key material is never cached.** Private keys and HMAC secrets are decrypted for one operation and cleared right after. With `SNAP_KMS_PROVIDER=aws-kms` that means one KMS `Decrypt` call per sign or verify: expect the KMS round trip on every request, and size the account's KMS request quota for your peak (these numbers use the local vault).
- **Scaling:** snapd is stateless apart from PostgreSQL, so throughput grows by adding replicas. The load generator had only 2 vCPU, so the HMAC numbers are a lower bound.
- Your numbers depend on network distance to snapd and PostgreSQL, disk `fsync` latency and the KMS provider.

## Project layout

```text
cmd/snapd-cli/          single binary entrypoint (serve + CLI)
internal/app/        daemon bootstrap from immutable SNAP_* env, HTTP lifecycle
internal/cli/        snapd subcommands (serve, preset, credentials)
pkg/canonical/       SNAP BI canonicalizer (paths, bodies, timestamps)
pkg/crypto/          RSA-SHA256, HMAC-SHA512, AES-256-GCM envelope sealing
pkg/diagnosis/       safe, human-readable signature-mismatch hints
pkg/engine/          runtime sign/verify, rotation, preset registry
pkg/httpapi/         REST API (Go 1.27 ServeMux)
pkg/preset/          snapd.cloud/v1 preset model, validator, golden-vector verifier
pkg/provider/        KMS providers (local vault, AWS KMS)
pkg/sdk/             Go client SDK
pkg/store/           PostgreSQL repositories and migrations
presets/schema/      JSON Schema for snapd.cloud/v1 bank presets
presets/banks/       community bank presets: <slug>/<payment-method>/<version>.yaml
```

## Development

```bash
make test             # go test -race ./... (needs Docker for Testcontainers PostgreSQL)
make coverage         # coverage report; CI requires ≥ 90%
make verify-presets   # schema rules + golden vectors for every bundled preset
make docker           # build the image locally
```

### CI/CD

| Workflow | Trigger | What it does |
|---|---|---|
| [`ci.yml`](./.github/workflows/ci.yml) | Pull request into `main`, `release`, `release/**` | Go changes: `go vet`, `go test -race`, coverage ≥ 90%. Preset changes: `snapd-cli preset verify`. |
| [`release-image.yml`](./.github/workflows/release-image.yml) | Manual (`version` input) | Tests the pinned `release` commit, pushes `ghcr.io/snapd-cloud/snapd:<version>` (amd64 + arm64, SBOM and provenance), then tags `v<version>` and publishes a GitHub Release with binaries and checksums |

## Contributing

Contributions are welcome, especially **new bank presets and versions**. Every bank behaves slightly differently, and a verified preset saves the next team weeks of UAT.

1. Fork the repository and create a branch from `main`.
2. Add or edit a preset under `presets/banks/<slug>/<payment-method>/<version>.yaml`:
   ```bash
   go run ./cmd/snapd-cli preset add --bank-name "..." --slug bsi --payment-method qris-mpm --version 1.0.0 ...
   go run ./cmd/snapd-cli preset verify --dir presets/banks
   ```
   Include provenance (`source`) and at least one positive and one negative golden vector. **Never commit real secrets or live client IDs.**
3. For code changes, follow TDD: write a failing test first. Every function needs a `Purpose:` / `Inputs:` / `Outputs:` doc comment, and every folder needs an `AGENTS.md`. Both rules are enforced by tests.
4. Open a pull request. CI must be green.

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the full preset schema and workflow.

## Security

Please **do not** open public issues for vulnerabilities. Report them privately through [GitHub Security Advisories](https://github.com/snapd-cloud/snapd/security/advisories/new).

## License

[Apache License 2.0](./LICENSE)
