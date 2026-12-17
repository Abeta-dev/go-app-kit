package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/abeta-dev/go-app-kit/outbox"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrMissingDB is returned by NewStore when db is nil.
var ErrMissingDB = errors.New("outbox/pgstore: database operator is required")

// DBOperator abstracts PostgreSQL operations across *pgxpool.Pool, *pgx.Conn, and pgx.Tx.
type DBOperator interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Option configures a PostgreSQL outbox Store.
type Option func(*Store)

// WithTableName configures a custom table name for outbox events (default: "outbox_events").
// Strictly validated via outbox.ValidateTableName before SQL interpolation.
func WithTableName(name string) Option {
	return func(s *Store) {
		if err := outbox.ValidateTableName(name); err != nil {
			s.initErr = err
			return
		}
		s.tableName = name
	}
}

// WithLeaseDuration sets the worker lease duration (default: 60s, minimum: 5s).
func WithLeaseDuration(d time.Duration) Option {
	return func(s *Store) {
		if d >= 5*time.Second {
			s.leaseDuration = d
		} else if d > 0 {
			s.leaseDuration = 5 * time.Second
		}
	}
}

// WithDedupeKeySupport enables PostgreSQL ON CONFLICT coalescing on the dedupe_key
// column added by outbox/ddl/003_outbox_dedupe_key.sql when event.DedupeKey is non-empty.
func WithDedupeKeySupport(enable bool) Option {
	return func(s *Store) {
		s.dedupeKeySupport = enable
	}
}

// Store is the PostgreSQL implementation of outbox.RelayStore, outbox.Rescheduler,
// and outbox.Enqueuer using FOR UPDATE SKIP LOCKED and UUID lease_token fencing.
type Store struct {
	db               DBOperator
	tableName        string
	leaseDuration    time.Duration
	dedupeKeySupport bool
	initErr          error
}

var (
	_ outbox.RelayStore  = (*Store)(nil)
	_ outbox.Rescheduler = (*Store)(nil)
	_ outbox.Enqueuer    = (*Store)(nil)
)

// NewStore creates a validated PostgreSQL outbox Store backed by db.
func NewStore(db DBOperator, opts ...Option) (*Store, error) {
	if db == nil {
		return nil, ErrMissingDB
	}

	s := &Store{
		db:            db,
		tableName:     "outbox_events",
		leaseDuration: 60 * time.Second,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.initErr != nil {
		return nil, s.initErr
	}
	return s, nil
}

// Enqueue persists event using the store's default database operator.
func (s *Store) Enqueue(ctx context.Context, event outbox.Event) error {
	return s.Insert(ctx, s.db, event)
}

// Insert persists an outbox event using op (typically an active pgx.Tx) or the store's default db when op is nil.
// When WithDedupeKeySupport(true) is configured and event.DedupeKey is non-empty, pending events sharing
// the same dedupe_key are atomically coalesced via ON CONFLICT DO UPDATE.
func (s *Store) Insert(ctx context.Context, op DBOperator, event outbox.Event) error {
	if op == nil {
		op = s.db
	}
	now := time.Now().UTC()
	if event.ID == uuid.Nil {
		event.ID = uuid.New()
	}
	if event.Status == "" {
		event.Status = outbox.StatusPending
	}
	if event.CreatedAt.IsZero() {
		event.CreatedAt = now
	}
	scheduledAt := event.ScheduledAt
	if scheduledAt.IsZero() {
		scheduledAt = now
	}
	nextRetryAt := event.NextRetryAt
	if nextRetryAt.IsZero() {
		nextRetryAt = scheduledAt
	}

	var err error
	if s.dedupeKeySupport && event.DedupeKey != "" {
		query := fmt.Sprintf(`
			INSERT INTO %s (
				id, aggregate_type, aggregate_id, event_type, dedupe_key, payload, status,
				retry_count, max_retries, scheduled_at, next_retry_at, created_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			ON CONFLICT (dedupe_key) WHERE status = 'PENDING' AND dedupe_key IS NOT NULL
			DO UPDATE SET
				aggregate_type = EXCLUDED.aggregate_type,
				aggregate_id   = EXCLUDED.aggregate_id,
				event_type     = EXCLUDED.event_type,
				payload        = EXCLUDED.payload,
				max_retries    = EXCLUDED.max_retries,
				scheduled_at   = EXCLUDED.scheduled_at,
				next_retry_at  = EXCLUDED.next_retry_at
		`, s.tableName)
		_, err = op.Exec(ctx, query,
			event.ID, event.AggregateType, event.AggregateID, event.EventType, event.DedupeKey,
			event.Payload, event.Status, event.RetryCount, event.MaxRetries,
			scheduledAt, nextRetryAt, event.CreatedAt,
		)
	} else {
		query := fmt.Sprintf(`
			INSERT INTO %s (
				id, aggregate_type, aggregate_id, event_type, payload, status,
				retry_count, max_retries, scheduled_at, next_retry_at, created_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		`, s.tableName)
		_, err = op.Exec(ctx, query,
			event.ID, event.AggregateType, event.AggregateID, event.EventType,
			event.Payload, event.Status, event.RetryCount, event.MaxRetries,
			scheduledAt, nextRetryAt, event.CreatedAt,
		)
	}
	if err != nil {
		return fmt.Errorf("outbox/pgstore: failed to insert outbox event: %w", err)
	}
	return nil
}

// FetchPendingBatch atomically claims up to limit ready outbox events via SELECT ... FOR UPDATE SKIP LOCKED.
func (s *Store) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	if limit <= 0 {
		limit = 50
	}

	leaseSecs := int(s.leaseDuration.Seconds())
	query := fmt.Sprintf(`WITH pending AS (
    SELECT id FROM %s
    WHERE (status = 'PENDING' OR (status = 'PROCESSING' AND locked_until < NOW()))
      AND next_retry_at <= NOW()
    ORDER BY created_at ASC
    LIMIT $1
    FOR UPDATE SKIP LOCKED
)
UPDATE %s
SET status = 'PROCESSING', locked_until = NOW() + INTERVAL '%ds', lease_token = gen_random_uuid()
WHERE id IN (SELECT id FROM pending)
RETURNING id, aggregate_type, aggregate_id, event_type, payload, retry_count, max_retries, status, locked_until, created_at, published_at, last_error, lease_token;`,
		s.tableName, s.tableName, leaseSecs,
	)

	rows, err := s.db.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("outbox/pgstore: failed to fetch pending outbox events: %w", err)
	}
	defer rows.Close()

	var events []outbox.Event
	for rows.Next() {
		var e outbox.Event
		var lastErr *string
		var publishedAt, lockedUntil *time.Time
		var leaseToken *uuid.UUID

		if err := rows.Scan(
			&e.ID, &e.AggregateType, &e.AggregateID, &e.EventType, &e.Payload,
			&e.RetryCount, &e.MaxRetries, &e.Status, &lockedUntil,
			&e.CreatedAt, &publishedAt, &lastErr, &leaseToken,
		); err != nil {
			return nil, fmt.Errorf("outbox/pgstore: failed to scan outbox event: %w", err)
		}
		if lastErr != nil {
			e.LastError = *lastErr
		}
		e.PublishedAt = publishedAt
		e.LockedUntil = lockedUntil
		e.LeaseToken = leaseToken
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("outbox/pgstore: row iteration error: %w", err)
	}
	return events, nil
}

func (s *Store) execFenced(ctx context.Context, opName, fencedSQL, unfencedSQL string, baseArgs []any, leaseToken []uuid.UUID) error {
	query := unfencedSQL
	args := baseArgs
	if len(leaseToken) > 0 && leaseToken[0] != uuid.Nil {
		query = fencedSQL
		args = append(append([]any(nil), baseArgs...), leaseToken[0])
	}
	tag, err := s.db.Exec(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("outbox/pgstore: %s: %w", opName, err)
	}
	if tag.RowsAffected() == 0 {
		return outbox.ErrLeaseExpired
	}
	return nil
}

// MarkPublished marks the event as StatusPublished with optional strict lease_token fencing.
func (s *Store) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	fenced := fmt.Sprintf(`
		UPDATE %s
		SET status = 'PUBLISHED', published_at = NOW(), locked_until = NULL, lease_token = NULL, last_error = NULL
		WHERE id = $1 AND lease_token = $2
	`, s.tableName)
	unfenced := fmt.Sprintf(`
		UPDATE %s
		SET status = 'PUBLISHED', published_at = NOW(), locked_until = NULL, lease_token = NULL, last_error = NULL
		WHERE id = $1
	`, s.tableName)
	return s.execFenced(ctx, "failed to mark outbox event published", fenced, unfenced, []any{id}, leaseToken)
}

// MarkFailed increments retry_count and transitions the event to StatusPending or StatusDeadLetter.
func (s *Store) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	newStatus := outbox.StatusPending
	if finalFail {
		newStatus = outbox.StatusDeadLetter
	}
	fenced := fmt.Sprintf(`
		UPDATE %s
		SET status = $1, retry_count = retry_count + 1, last_error = $2,
		    scheduled_at = $3, next_retry_at = $3, locked_until = NULL, lease_token = NULL
		WHERE id = $4 AND lease_token = $5
	`, s.tableName)
	unfenced := fmt.Sprintf(`
		UPDATE %s
		SET status = $1, retry_count = retry_count + 1, last_error = $2,
		    scheduled_at = $3, next_retry_at = $3, locked_until = NULL, lease_token = NULL
		WHERE id = $4
	`, s.tableName)
	return s.execFenced(ctx, "failed to update failed outbox event", fenced, unfenced, []any{newStatus, lastErr, nextRetry, id}, leaseToken)
}

// Reschedule returns the event to StatusPending at nextAttemptAt without incrementing retry_count.
func (s *Store) Reschedule(ctx context.Context, id uuid.UUID, nextAttemptAt time.Time, reason string, leaseToken ...uuid.UUID) error {
	fenced := fmt.Sprintf(`
		UPDATE %s
		SET status = 'PENDING', last_error = $1, scheduled_at = $2, next_retry_at = $2,
		    locked_until = NULL, lease_token = NULL
		WHERE id = $3 AND lease_token = $4
	`, s.tableName)
	unfenced := fmt.Sprintf(`
		UPDATE %s
		SET status = 'PENDING', last_error = $1, scheduled_at = $2, next_retry_at = $2,
		    locked_until = NULL, lease_token = NULL
		WHERE id = $3
	`, s.tableName)
	return s.execFenced(ctx, "failed to reschedule outbox event", fenced, unfenced, []any{reason, nextAttemptAt, id}, leaseToken)
}
