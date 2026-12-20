-- 002: one bank credential shared by many connections, versioned as bundles.
--
-- A bank credential holds the 4-leg material (X-CLIENT-KEY, Client Secret, bank .pem,
-- our RSA key, callback secret) per environment. Every rotation writes a new credential
-- version; the previous version stays VERIFY_ONLY until its grace window ends or an
-- operator retires it early. Connections (bank + payment method + preset version) point
-- at one credential, so one rotation covers every service of that bank.

CREATE TABLE IF NOT EXISTS bank_credentials (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    -- Immutable: the name is part of every envelope's AAD scope.
    name TEXT NOT NULL,
    bank_slug TEXT NOT NULL,
    bank_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    -- NULL follows the workspace or daemon default for that environment.
    sandbox_grace_hours INT CHECK (sandbox_grace_hours BETWEEN 0 AND 720),
    production_grace_hours INT CHECK (production_grace_hours BETWEEN 0 AND 720),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT bank_credentials_tenant_name_key UNIQUE (tenant_id, name)
);

ALTER TABLE connections ADD COLUMN credential_id UUID REFERENCES bank_credentials(id);
ALTER TABLE connections ADD COLUMN sandbox_base_url TEXT NOT NULL DEFAULT '';
ALTER TABLE connections ADD COLUMN production_base_url TEXT NOT NULL DEFAULT '';

-- Every existing connection becomes its own credential. Naming it after the alias keeps
-- the envelope AAD scope byte-identical, so already sealed keys stay readable.
INSERT INTO bank_credentials (id, tenant_id, name, bank_slug, bank_name, sandbox_grace_hours, production_grace_hours, created_at)
SELECT gen_random_uuid(), tenant_id, alias, bank_slug, bank_name,
       CASE WHEN rotation_grace_hours <> 24 THEN LEAST(rotation_grace_hours, 720) END,
       CASE WHEN rotation_grace_hours <> 24 THEN LEAST(rotation_grace_hours, 720) END,
       created_at
FROM connections;

UPDATE connections c SET credential_id = b.id
FROM bank_credentials b
WHERE b.tenant_id = c.tenant_id AND b.name = c.alias;

ALTER TABLE connections ALTER COLUMN credential_id SET NOT NULL;
ALTER TABLE connections DROP COLUMN rotation_grace_hours;
CREATE INDEX IF NOT EXISTS idx_connections_credential ON connections (credential_id);

ALTER TABLE key_versions ADD COLUMN credential_id UUID REFERENCES bank_credentials(id) ON DELETE CASCADE;
UPDATE key_versions k SET credential_id = c.credential_id FROM connections c WHERE c.id = k.connection_id;
ALTER TABLE key_versions ALTER COLUMN credential_id SET NOT NULL;

CREATE TABLE IF NOT EXISTS credential_versions (
    id UUID PRIMARY KEY,
    credential_id UUID NOT NULL REFERENCES bank_credentials(id) ON DELETE CASCADE,
    environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'production')),
    version INT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('ACTIVE', 'VERIFY_ONLY', 'RETIRED')),
    outbound_base_url TEXT NOT NULL DEFAULT '',
    outbound_client_key TEXT NOT NULL DEFAULT '',
    outbound_partner_id TEXT NOT NULL DEFAULT '',
    partner_code TEXT NOT NULL DEFAULT '',
    inbound_client_key TEXT NOT NULL DEFAULT '',
    inbound_partner_id TEXT NOT NULL DEFAULT '',
    outbound_rsa_key_id UUID REFERENCES key_versions(id),
    outbound_hmac_key_id UUID REFERENCES key_versions(id),
    inbound_bank_key_id UUID REFERENCES key_versions(id),
    inbound_callback_key_id UUID REFERENCES key_versions(id),
    changed_components JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    superseded_at TIMESTAMPTZ,
    verify_until TIMESTAMPTZ,
    retired_at TIMESTAMPTZ,
    retired_by TEXT NOT NULL DEFAULT '',
    retire_reason TEXT NOT NULL DEFAULT '',
    CONSTRAINT credential_versions_scope_version_key UNIQUE (credential_id, environment, version)
);

CREATE UNIQUE INDEX IF NOT EXISTS credential_versions_one_active
    ON credential_versions (credential_id, environment) WHERE state = 'ACTIVE';
CREATE INDEX IF NOT EXISTS idx_credential_versions_live
    ON credential_versions (credential_id, environment, state, version DESC);

-- Version 1 of each migrated credential: the endpoint coordinates plus the ACTIVE keys.
-- Keys that were in a grace window are not carried over.
INSERT INTO credential_versions (
    id, credential_id, environment, version, state,
    outbound_base_url, outbound_client_key, outbound_partner_id, partner_code,
    inbound_client_key, inbound_partner_id,
    outbound_rsa_key_id, outbound_hmac_key_id, inbound_bank_key_id, inbound_callback_key_id,
    created_by
)
SELECT gen_random_uuid(), c.credential_id, envs.environment, 1, 'ACTIVE',
       COALESCE(pe.outbound_base_url, ''), COALESCE(pe.outbound_client_key, ''),
       COALESCE(pe.outbound_partner_id, ''), COALESCE(pe.partner_code, ''),
       COALESCE(pe.inbound_client_key, ''), COALESCE(pe.inbound_partner_id, ''),
       (SELECT k.id FROM key_versions k WHERE k.connection_id = c.id AND k.environment = envs.environment
          AND k.key_role = 'outbound_rsa' AND k.state = 'ACTIVE' ORDER BY k.version DESC LIMIT 1),
       (SELECT k.id FROM key_versions k WHERE k.connection_id = c.id AND k.environment = envs.environment
          AND k.key_role = 'outbound_hmac' AND k.state = 'ACTIVE' ORDER BY k.version DESC LIMIT 1),
       (SELECT k.id FROM key_versions k WHERE k.connection_id = c.id AND k.environment = envs.environment
          AND k.key_role = 'inbound_bank_rsa_pub' AND k.state = 'ACTIVE' ORDER BY k.version DESC LIMIT 1),
       (SELECT k.id FROM key_versions k WHERE k.connection_id = c.id AND k.environment = envs.environment
          AND k.key_role = 'inbound_callback_hmac' AND k.state = 'ACTIVE' ORDER BY k.version DESC LIMIT 1),
       'migration'
FROM connections c
CROSS JOIN (VALUES ('sandbox'), ('production')) AS envs(environment)
LEFT JOIN partner_endpoints pe ON pe.connection_id = c.id AND pe.environment = envs.environment
WHERE pe.id IS NOT NULL
   OR EXISTS (SELECT 1 FROM key_versions k WHERE k.connection_id = c.id
                AND k.environment = envs.environment AND k.state = 'ACTIVE');

-- Key rows are now plain material; their lifecycle lives on credential_versions.
DELETE FROM key_versions k
WHERE NOT EXISTS (
    SELECT 1 FROM credential_versions v
    WHERE k.id IN (v.outbound_rsa_key_id, v.outbound_hmac_key_id, v.inbound_bank_key_id, v.inbound_callback_key_id)
);
ALTER TABLE key_versions DROP COLUMN connection_id;
ALTER TABLE key_versions DROP COLUMN state;
ALTER TABLE key_versions DROP COLUMN verify_until;
ALTER TABLE key_versions
    ADD CONSTRAINT key_versions_credential_role_version_key UNIQUE (credential_id, environment, key_role, version);

DROP TABLE IF EXISTS partner_endpoints;

CREATE INDEX IF NOT EXISTS idx_audit_events_usage
    ON audit_events (tenant_id, environment, connection_alias, occurred_at DESC);
