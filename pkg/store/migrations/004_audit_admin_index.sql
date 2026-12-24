-- 004: find administrative changes without reading every sign and verify of a busy tenant.
CREATE INDEX IF NOT EXISTS idx_audit_events_admin
    ON audit_events (tenant_id, occurred_at DESC, id DESC)
    WHERE direction IN ('ADMIN', 'CATALOG');
