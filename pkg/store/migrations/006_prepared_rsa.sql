-- 006: an outbound RSA key that exists but does not sign yet. The bank gets its public key first; activating it later
-- writes a normal credential version. At most one waits per credential environment.
CREATE TABLE IF NOT EXISTS prepared_rsa_keys (
    credential_id UUID NOT NULL REFERENCES bank_credentials(id) ON DELETE CASCADE,
    environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'production')),
    key_version_id UUID NOT NULL REFERENCES key_versions(id) ON DELETE CASCADE,
    PRIMARY KEY (credential_id, environment)
);
