# AGENTS.md — `snapd-core/e2e`

## 1. Folder Purpose
End-to-end scripts that drive the real `snapd-cli` daemon and CLI against real dependencies. `escrow-kms.sh` runs escrow on AWS KMS through the Floci emulator (`floci/floci`): two CMKs (runtime and escrow), seal-on-write, export and offline opening, plus the startup refusals for a shared or unusable escrow key.

## 2. Source Code Standards
- Use the shipped binary and public HTTP/CLI surfaces only; no test hooks.
- Check results independently (DER hash of the escrowed private key against the published public key, envelope KEK ids in PostgreSQL, Floci Decrypt calls).
- Never print secrets; evidence holds checks and logs only, and the opened directory and identity file are deleted.

## 3. Test-Driven Development (TDD)
- Every change to escrow configuration, the KMS provider or the bundle path must keep `RESULT: PASS`. Run on a Modal VM (`modalbox`), never on a laptop: Docker, Go builds and emulators are heavy.
