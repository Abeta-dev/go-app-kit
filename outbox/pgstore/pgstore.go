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
	base             outbox.Store
	rescheduler      outbox.Rescheduler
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
	// Delegates shared PostgreSQL leasing/fencing operations to a single source of truth
	// until the legacy outbox.NewPGStore shim moves into outbox/pgstore in >= v0.16.0.
	//nolint:staticcheck // Single-source PG query/scan delegation during N+2 deprecation window.
	s.base = outbox.NewPGStore(db, outbox.WithTableName(s.tableName), outbox.WithLeaseDuration(s.leaseDuration))
	s.rescheduler = s.base.(outbox.Rescheduler)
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
	if event.ScheduledAt.IsZero() {
		event.ScheduledAt = now
	}
	if event.NextRetryAt.IsZero() {
		event.NextRetryAt = event.ScheduledAt
	}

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
		if _, err := op.Exec(ctx, query,
			event.ID, event.AggregateType, event.AggregateID, event.EventType, event.DedupeKey,
			event.Payload, event.Status, event.RetryCount, event.MaxRetries,
			event.ScheduledAt, event.NextRetryAt, event.CreatedAt,
		); err != nil {
			return fmt.Errorf("outbox/pgstore: failed to insert outbox event: %w", err)
		}
		return nil
	}

	return s.base.Insert(ctx, op, event)
}

// FetchPendingBatch atomically claims up to limit ready outbox events via SELECT ... FOR UPDATE SKIP LOCKED.
func (s *Store) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	return s.base.FetchPendingBatch(ctx, limit)
}

// MarkPublished marks the event as StatusPublished with optional strict lease_token fencing.
func (s *Store) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	return s.base.MarkPublished(ctx, id, leaseToken...)
}

// MarkFailed increments retry_count and transitions the event to StatusPending or StatusDeadLetter.
func (s *Store) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	return s.base.MarkFailed(ctx, id, lastErr, nextRetry, finalFail, leaseToken...)
}

// Reschedule returns the event to StatusPending at nextAttemptAt without incrementing retry_count.
func (s *Store) Reschedule(ctx context.Context, id uuid.UUID, nextAttemptAt time.Time, reason string, leaseToken ...uuid.UUID) error {
	return s.rescheduler.Reschedule(ctx, id, nextAttemptAt, reason, leaseToken...)
}
