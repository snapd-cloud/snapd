-- 007: find failed calls without reading every successful sign and verify of a busy tenant.
CREATE INDEX IF NOT EXISTS idx_audit_events_failed
    ON audit_events (tenant_id, occurred_at DESC, id DESC)
    WHERE result NOT IN ('OK', 'VALID');
