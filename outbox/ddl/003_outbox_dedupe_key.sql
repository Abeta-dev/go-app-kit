-- 003_outbox_dedupe_key.sql: Optional additive column and partial unique index
-- enabling DedupeKey coalescing for pending outbox events in PostgreSQL.

ALTER TABLE outbox_events
    ADD COLUMN IF NOT EXISTS dedupe_key TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_pending_dedupe_key
    ON outbox_events (dedupe_key)
    WHERE status = 'PENDING' AND dedupe_key IS NOT NULL;
