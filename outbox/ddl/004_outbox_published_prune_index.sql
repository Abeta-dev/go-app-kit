-- 004_outbox_published_prune_index.sql: Partial index for pgstore.PrunePublished.
-- PrunePublished deletes PUBLISHED rows older than a retention in batches,
-- ordered by published_at. Without this index every batch scans and sorts all
-- published rows. Idempotent; safe to re-run. If you use pgstore.WithTableName,
-- replace outbox_events with your table name.
-- On a large live table, run it as CREATE INDEX CONCURRENTLY IF NOT EXISTS
-- outside a transaction instead, to avoid blocking writes while it builds.

CREATE INDEX IF NOT EXISTS idx_outbox_published_prune
    ON outbox_events (published_at)
    WHERE status = 'PUBLISHED';
