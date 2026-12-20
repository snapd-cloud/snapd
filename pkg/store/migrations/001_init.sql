CREATE TABLE IF NOT EXISTS bank_presets (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    bank_name TEXT NOT NULL,
    slug TEXT NOT NULL,
    payment_method TEXT NOT NULL,
    version TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_title TEXT NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    source_reference TEXT NOT NULL DEFAULT '',
    contributors JSONB NOT NULL DEFAULT '[]'::jsonb,
    last_changed TIMESTAMPTZ NOT NULL,
    latest_changes TEXT NOT NULL,
    schema_yaml TEXT NOT NULL,
    schema_hash TEXT NOT NULL,
    verified_vectors_count INT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT bank_presets_tenant_coords_key UNIQUE (tenant_id, slug, payment_method, version)
);

ALTER TABLE bank_presets ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
ALTER TABLE bank_presets DROP CONSTRAINT IF EXISTS bank_presets_slug_payment_method_version_key;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'bank_presets_tenant_coords_key'
    ) THEN
        ALTER TABLE bank_presets
            ADD CONSTRAINT bank_presets_tenant_coords_key UNIQUE (tenant_id, slug, payment_method, version);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS connections (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    alias TEXT NOT NULL,
    bank_slug TEXT NOT NULL,
    bank_name TEXT NOT NULL,
    payment_method TEXT NOT NULL,
    preset_version TEXT NOT NULL,
    profile_yaml_snapshot TEXT NOT NULL,
    profile_hash_sha256 TEXT NOT NULL,
    sandbox_status TEXT NOT NULL DEFAULT 'UNCONFIGURED',
    prod_status TEXT NOT NULL DEFAULT 'UNCONFIGURED',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    anti_replay_window_sec INT NOT NULL DEFAULT 300,
    rotation_grace_hours INT NOT NULL DEFAULT 24,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, alias)
);

CREATE TABLE IF NOT EXISTS partner_endpoints (
    id UUID PRIMARY KEY,
    connection_id UUID NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
    environment TEXT NOT NULL,
    outbound_base_url TEXT NOT NULL,
    outbound_client_key TEXT NOT NULL,
    outbound_partner_id TEXT NOT NULL,
    partner_code TEXT NOT NULL DEFAULT '',
    inbound_client_key TEXT NOT NULL,
    inbound_partner_id TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (connection_id, environment)
);

CREATE TABLE IF NOT EXISTS key_versions (
    id UUID PRIMARY KEY,
    connection_id UUID NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
    environment TEXT NOT NULL,
    key_role TEXT NOT NULL,
    version INT NOT NULL,
    provider TEXT NOT NULL,
    encrypted_envelope BYTEA,
    public_pem TEXT NOT NULL DEFAULT '',
    fingerprint_sha256 TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL,
    verify_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (connection_id, environment, key_role, version)
);

CREATE INDEX IF NOT EXISTS idx_key_versions_lookup
    ON key_versions (connection_id, environment, key_role, state, version DESC);

CREATE TABLE IF NOT EXISTS app_api_keys (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash_sha256 TEXT NOT NULL UNIQUE,
    environment TEXT NOT NULL,
    allowed_connections JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_directions JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_events (
    id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    app_api_key_id UUID,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    connection_alias TEXT NOT NULL,
    environment TEXT NOT NULL,
    direction TEXT NOT NULL,
    method_path TEXT NOT NULL,
    key_version INT NOT NULL DEFAULT 0,
    result TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    diagnosis_hint TEXT NOT NULL DEFAULT '',
    latency_ms BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_audit_events_occurred_at
    ON audit_events (tenant_id, occurred_at DESC);
