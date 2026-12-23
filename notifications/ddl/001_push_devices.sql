-- 001_push_devices.sql: Multi-tenant push device registrations for Web Push (RFC 8291/8292),
-- FCM HTTP v1, and direct APNs HTTP/2 delivery.
-- Enforces unique (tenant_id, device_id) ownership so shared devices atomically rebind
-- (updating or clearing consent_version) without leaking notifications across users.

CREATE TABLE IF NOT EXISTS push_devices (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    transport VARCHAR(32) NOT NULL,
    platform VARCHAR(32) NOT NULL DEFAULT '',
    web_push JSONB,
    token TEXT NOT NULL DEFAULT '',
    locale VARCHAR(32) NOT NULL DEFAULT '',
    timezone VARCHAR(64) NOT NULL DEFAULT '',
    app_version VARCHAR(64) NOT NULL DEFAULT '',
    consent_version VARCHAR(64) NOT NULL DEFAULT '',
    failure_count INT NOT NULL DEFAULT 0,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_push_devices_tenant_device UNIQUE (tenant_id, device_id)
);

-- Partial index serving ListActiveDevices(tenant_id, user_id) in deterministic device_id order
-- without scanning revoked device history.
CREATE INDEX IF NOT EXISTS idx_push_devices_active_user
    ON push_devices (tenant_id, user_id, device_id ASC)
    WHERE revoked_at IS NULL;

-- Multi-tenant Row-Level Security (RLS) template (enable in deployments using session tenant context):
--   ALTER TABLE push_devices ENABLE ROW LEVEL SECURITY;
--   CREATE POLICY push_devices_tenant_isolation ON push_devices
--       USING (tenant_id = current_setting('app.current_tenant_id', true))
--       WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));
