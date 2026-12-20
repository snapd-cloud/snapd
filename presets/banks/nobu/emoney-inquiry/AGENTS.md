# AGENTS.md — `snapd-core/presets/banks/nobu/emoney-inquiry`

## 1. Folder Purpose
Houses the official **Bank Nobu** `emoney-inquiry` (`2.4.0.yaml`) preset containing the canonical **Nobu Signature Guidance v2.4 §C** golden reference vector (`PdNqt5DmWY/pVEB20cI4L9ClQK1jJs0MB0WDb+d+iIgbTB8uNT9HXQgf/Jk7K+Zk3Q/WsJbqiOE0yYmur4+uPA==`).

## 2. Authoring Rules
- Never alter the verified v2.4 §C reference vector values; add new versions as separate `<version>.yaml` files.

## 3. Test-Driven Development (TDD)
- Follow **TDD**: this preset acts as a mandatory CI regression gate verified on every test run.
