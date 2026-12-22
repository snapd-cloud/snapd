# AGENTS.md — `snapd-core/pkg/escrow`

## 1. Folder Purpose
Seal-on-write escrow and locked export bundles (`snapd.cloud/bundle/v1`).
- **Inner layer**: every escrowed secret (our RSA private key when the credential uses Escrow mode, the Bank's Client Secret, our Callback Secret) is age-encrypted (X25519) to the workspace **Recovery Key** recipient the moment it enters snapd. snapd never holds the Recovery Key identity.
- **Outer layer**: the inner ciphertext is wrapped under a separate escrow key, bound by `ItemAAD` to tenant, credential, environment, role and key version id: either a local KEK (`SNAP_ESCROW_KEK`, `LocalWrapper`) or a dedicated AWS KMS CMK (`SNAP_ESCROW_KMS_KEY_ID`, `provider.KMSEscrowWrapper`). `FromEnv` refuses both at once and a KMS escrow key equal to the runtime key; `Probe` runs at startup.
- **Bundle signer**: `Signer` is either `LocalSigner` (`SNAP_BUNDLE_SIGNING_KEY`) or `provider.KMSBundleSigner` (`SNAP_BUNDLE_SIGNING_KMS_KEY_ID`, AWS KMS Ed25519). `Probe` also signs and verifies once at startup.
- **Bundle**: a tar with a signed plaintext `manifest.json` (file list, digests, omissions) and one `items/<path>.age` per item. Paths are a closed set.

## 2. Source Code Standards
- Never accept a secret path as plaintext in `BuildBundle`; secrets arrive sealed.
- Never pad, hash or decode secret bytes; 36-byte UUID secrets round-trip verbatim.
- Readers fail closed: signature first, then per-item SHA-256, then unexpected entries.
- `Purpose:`, `Inputs:`, `Outputs:` comments above every function.

## 3. Test-Driven Development (TDD)
- Pure package; tests need no database. Cover round-trip, wrong Recovery Key, tampered manifest, swapped item and invalid contents.
