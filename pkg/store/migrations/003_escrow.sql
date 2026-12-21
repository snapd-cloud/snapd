-- 003: seal-on-write escrow to a workspace Recovery Key.
--
-- escrow_recipients holds the Recovery Key public recipient (age X25519) per tenant. Only the public half is ever
-- stored. escrow_items holds, per key version, the secret age-encrypted to that recipient and then wrapped under the
-- separate escrow KEK. A key version without an escrow item is either a non-exportable RSA key or a secret that
-- entered before the Recovery Key existed.

CREATE TABLE IF NOT EXISTS escrow_recipients (
    tenant_id TEXT PRIMARY KEY,
    recipient TEXT NOT NULL CHECK (recipient LIKE 'age1%'),
    fingerprint TEXT NOT NULL,
    set_by TEXT NOT NULL DEFAULT '',
    set_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS escrow_items (
    key_version_id UUID PRIMARY KEY REFERENCES key_versions(id) ON DELETE CASCADE,
    recipient_fingerprint TEXT NOT NULL,
    wrapped_ciphertext BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
