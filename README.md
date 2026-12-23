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

[Quick start](#quick-start) · [Configuration](https://docs.snapd.cloud/en/guides/self-host/) · [CLI](#cli-snapd-cli) · [API](#runtime-api) · [Contributing](./CONTRIBUTING.md)

</div>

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
- **One small static binary, `snapd-cli`**: it is both the daemon (`snapd-cli serve`) and the CLI (`snapd-cli preset`, `snapd-cli credentials`).

## Quick start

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
    image: ghcr.io/snapd-cloud/snapd:latest   # pin a version in production, e.g. :0.3.0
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

## Escrow (optional)

Escrow lets you move a bank credential to another KMS, HSM or host without asking the bank to issue new keys. It is **off by default**. Signing and verification work the same either way.

| | Escrow off (default) | Escrow on |
|---|---|---|
| Client Secret and Callback Secret | Can never be exported | An extra copy is sealed to your Recovery Key when the secret is stored |
| Our RSA private key | Can never be exported | Still not exportable, unless the key was created with `"escrowOutboundRsa": true` |
| `snapd-cli escrow export` | Fails with `ESCROW_DISABLED` | Returns a signed, encrypted bundle that only your Recovery Key can open |
| If you lose the snapd database or master key | Get new credentials from the bank | Open a bundle you exported earlier and import the keys elsewhere |

To turn it on:

1. Set `SNAP_ESCROW_KEK` and `SNAP_BUNDLE_SIGNING_KEY`, each a different 32-byte key from `openssl rand -hex 32`, and restart snapd. Setting only one of them stops snapd from starting.
2. On a separate machine, run `snapd-cli escrow keygen --out recovery.key` and keep that file offline.
3. Register its public key with `snapd-cli escrow set-recipient --recipient age1...`. Nothing is sealed until this is done.

Secrets stored before step 3 are not sealed. Rotate them to include them. See the [Recovery Key guide](https://docs.snapd.cloud/en/guides/recovery/) for AWS KMS keys, export and opening a bundle.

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

See the API reference at [docs.snapd.cloud](https://docs.snapd.cloud/en/api/).

## Performance

| Endpoint | Leg | Crypto | 1 concurrent<br>p50 / p99 | 16 concurrent<br>req/s · p99 | 64 concurrent<br>req/s · p99 |
|---|---|---|---|---|---|
| `POST /v1/sign/outbound` | 1: B2B access token, a new timestamp on every request | RSA-2048 sign | 1.77 / 2.57 ms | 2,815 · 15.4 ms | **2,926** · 68.2 ms |
| `POST /v1/sign/outbound` | 1: B2B access token, timestamp set by snapd (many requests in the same second) | RSA-2048 sign, reused | 0.45 / 0.71 ms | 15,151 · 2.8 ms | **20,028** · 17.7 ms |
| `POST /v1/sign/outbound` | 2: service (`qr-mpm-generate`) | HMAC-SHA512 | 0.46 / 0.68 ms | 14,107 · 3.4 ms | **18,304** · 18.9 ms |
| `POST /v1/verify/inbound` | 3: bank B2B token request | RSA-2048 verify | 0.48 / 0.69 ms | 14,122 · 3.6 ms | **17,511** · 17.8 ms |
| `POST /v1/verify/inbound` | 4: callback (`qr-mpm-notify`) | HMAC-SHA512 | 0.46 / 0.70 ms | 14,343 · 3.3 ms | **18,854** · 17.8 ms |

## Security

Please **do not** open public issues for vulnerabilities. Report them privately through [GitHub Security Advisories](https://github.com/snapd-cloud/snapd/security/advisories/new).

## License

[Apache License 2.0](./LICENSE)
