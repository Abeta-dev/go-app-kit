-- 001_audit_logs.sql: Compliance audit trail table partitioned by range.
-- Captures who did what, when, from where, and exact state diffs.
-- Append-only for application roles; database owner/superuser can bypass unless cryptographic hash-chaining is present.

CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID DEFAULT gen_random_uuid(),
    actor_id VARCHAR(64) NOT NULL,
    actor_email VARCHAR(128),
    actor_role VARCHAR(64),
    ip_address VARCHAR(45),
    user_agent TEXT,
    action VARCHAR(64) NOT NULL,
    entity_type VARCHAR(64) NOT NULL,
    entity_id VARCHAR(128) NOT NULL,
    before_state JSONB,
    after_state JSONB,
    diff JSONB,
    comment TEXT,
    metadata JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

-- Default partition ensures fail-safe ingestion even before date partitions are pre-provisioned
CREATE TABLE IF NOT EXISTS audit_logs_default 
    PARTITION OF audit_logs DEFAULT;

-- Composite indexes on the partitioned table for rapid temporal lookups
CREATE INDEX IF NOT EXISTS idx_audit_entity 
    ON audit_logs (entity_type, entity_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_actor 
    ON audit_logs (actor_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_action 
    ON audit_logs (action, created_at DESC);

-- Composite per-tenant chain tail lookup index (accelerates audit/pgstore.Store.LastHash)
CREATE INDEX IF NOT EXISTS idx_audit_tenant_chain_tail
    ON audit_logs ((COALESCE(metadata->>'tenant_id', '')), created_at DESC, id DESC)
    WHERE COALESCE(metadata->>'hash', '') <> '';

-- Multi-replica fork protection:
-- 1. audit/pgstore automatically serializes concurrent writers per tenant via
--    SELECT pg_advisory_xact_lock(hashtextextended('audit:<table>:' || tenant_id, 0))
--    whenever backed by a TxBeginner (*pgxpool.Pool / *pgx.Conn) or WithAdvisoryLock(true).
-- 2. On range-partitioned audit_logs tables, PostgreSQL requires the partition
--    key (created_at) in any unique index; this partial unique index prevents
--    same-timestamp forks within a partition while advisory locking serializes
--    across partitions. Non-partitioned deployments may drop created_at to
--    enforce global (tenant_id, prev_hash) uniqueness directly in the catalog:
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_tenant_prev_hash_unique
    ON audit_logs ((COALESCE(metadata->>'tenant_id', '')), (metadata->>'prev_hash'), created_at)
    WHERE COALESCE(metadata->>'hash', '') <> '';

-- Enforce append-only table constraints: append-only for application roles; database owner/superuser can bypass unless cryptographic hash-chaining is present
CREATE OR REPLACE FUNCTION prevent_audit_log_modification()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Audit logs are append-only for application roles; database owner/superuser can bypass. UPDATE and DELETE operations are forbidden.';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prevent_audit_log_modification ON audit_logs;
CREATE TRIGGER trg_prevent_audit_log_modification
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_modification();

DROP TRIGGER IF EXISTS trg_prevent_audit_log_default_modification ON audit_logs_default;
CREATE TRIGGER trg_prevent_audit_log_default_modification
    BEFORE UPDATE OR DELETE ON audit_logs_default
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_modification();

-- Defense-in-depth permission revocation: ensure table is append-only for application roles (database owner/superuser can bypass)
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM app_user';
    END IF;
END
$$;


