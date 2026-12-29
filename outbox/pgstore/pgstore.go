package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/abeta-dev/go-app-kit/outbox"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	// ErrMissingDB is returned by NewStore when db is nil.
	ErrMissingDB = errors.New("outbox/pgstore: database operator is required")
	// ErrDedupeKeyDisabled is returned by Insert/Enqueue when event.DedupeKey is non-empty
	// but WithDedupeKeySupport(true) was not enabled on Store (preventing silent dedupe loss).
	ErrDedupeKeyDisabled = errors.New("outbox/pgstore: dedupe_key requires WithDedupeKeySupport(true)")
)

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
			s.leaseDuration = d.Truncate(time.Millisecond)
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

type fencedSQL struct {
	fenced   string
	unfenced string
}

type storeQueries struct {
	insert                string
	insertDedupe          string
	fetch                 string
	prunePublished        string
	markPublished         fencedSQL
	markFailed            fencedSQL
	reschedule            fencedSQL
	markFailedDedupe      fencedSQL
	markFailedClearDedupe fencedSQL
	rescheduleDedupe      fencedSQL
	rescheduleClearDedupe fencedSQL
}

// Store is the PostgreSQL implementation of outbox.RelayStore, outbox.Rescheduler,
// and outbox.Enqueuer using FOR UPDATE SKIP LOCKED and UUID lease_token fencing.
type Store struct {
	db               DBOperator
	tableName        string
	leaseDuration    time.Duration
	dedupeKeySupport bool
	initErr          error
	queries          storeQueries
}

var (
	_ outbox.RelayStore            = (*Store)(nil)
	_ outbox.Rescheduler           = (*Store)(nil)
	_ outbox.Enqueuer              = (*Store)(nil)
	_ outbox.LeaseDurationProvider = (*Store)(nil)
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
	s.precomputeQueries()
	if s.dedupeKeySupport {
		s.precomputeDedupeQueries()
	}
	return s, nil
}

// LeaseDuration returns the configured PostgreSQL worker lease duration.
func (s *Store) LeaseDuration() time.Duration {
	return s.leaseDuration
}

func makeFencedSQL(updateClause, idCond, fencedCond string) fencedSQL {
	return fencedSQL{
		fenced:   updateClause + "\n\t\tWHERE " + fencedCond,
		unfenced: updateClause + "\n\t\tWHERE " + idCond,
	}
}

func buildFetchSQL(tableName string, leaseMillis int64, withDedupe bool) string {
	dedupeCol := ""
	if withDedupe {
		dedupeCol = "COALESCE(dedupe_key, ''), "
	}
	return fmt.Sprintf(`WITH pending AS (
    SELECT id FROM %s
    WHERE (status = 'PENDING' OR (status = 'PROCESSING' AND locked_until < NOW()))
      AND next_retry_at <= NOW()
    ORDER BY created_at ASC
    LIMIT $1
    FOR UPDATE SKIP LOCKED
)
UPDATE %s
SET status = 'PROCESSING', locked_until = NOW() + INTERVAL '%d milliseconds', lease_token = gen_random_uuid()
WHERE id IN (SELECT id FROM pending)
RETURNING id, aggregate_type, aggregate_id, event_type, %spayload, retry_count, max_retries, status, locked_until, created_at, published_at, last_error, lease_token;`,
		tableName, tableName, leaseMillis, dedupeCol)
}

func (s *Store) precomputeQueries() {
	s.queries.insert = fmt.Sprintf(`
		INSERT INTO %s (
			id, aggregate_type, aggregate_id, event_type, payload, status,
			retry_count, max_retries, scheduled_at, next_retry_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, s.tableName)
	s.queries.fetch = buildFetchSQL(s.tableName, s.leaseDuration.Milliseconds(), s.dedupeKeySupport)
	s.queries.prunePublished = fmt.Sprintf(`DELETE FROM %[1]s WHERE id IN (
		SELECT id FROM %[1]s
		WHERE status = 'PUBLISHED' AND published_at < NOW() - make_interval(secs => $1)
		ORDER BY published_at
		LIMIT $2
		FOR UPDATE SKIP LOCKED
	)`, s.tableName)

	pubUpdate := fmt.Sprintf(`
		UPDATE %s
		SET status = 'PUBLISHED', published_at = NOW(), locked_until = NULL, lease_token = NULL, last_error = NULL`, s.tableName)
	s.queries.markPublished = makeFencedSQL(pubUpdate, "id = $1", "id = $1 AND lease_token = $2")

	failUpdate := fmt.Sprintf(`
		UPDATE %s
		SET status = $1,
		    retry_count = retry_count + 1,
		    last_error = $2,
		    scheduled_at = $3,
		    next_retry_at = $3,
		    locked_until = NULL,
		    lease_token = NULL`, s.tableName)
	s.queries.markFailed = makeFencedSQL(failUpdate, "id = $4", "id = $4 AND lease_token = $5")

	reschedUpdate := fmt.Sprintf(`
		UPDATE %s
		SET status = 'PENDING',
		    last_error = $1,
		    scheduled_at = $2,
		    next_retry_at = $2,
		    locked_until = NULL,
		    lease_token = NULL`, s.tableName)
	s.queries.reschedule = makeFencedSQL(reschedUpdate, "id = $3", "id = $3 AND lease_token = $4")
}

func (s *Store) precomputeDedupeQueries() {
	s.queries.insertDedupe = buildDedupeInsertSQL(s.tableName)

	dedupeClearExpr := fmt.Sprintf(`CASE
		        WHEN o.dedupe_key IS NOT NULL AND EXISTS (
		            SELECT 1 FROM %s o2
		            WHERE o2.dedupe_key = o.dedupe_key
		              AND o2.status = 'PENDING'
		              AND o2.id <> o.id
		        ) THEN NULL
		        ELSE o.dedupe_key
		    END`, s.tableName)

	failUpdate := fmt.Sprintf(`
		UPDATE %s AS o
		SET status = $1, retry_count = retry_count + 1, last_error = $2,
		    scheduled_at = $3, next_retry_at = $3, locked_until = NULL, lease_token = NULL,
		    dedupe_key = %s`, s.tableName, dedupeClearExpr)
	s.queries.markFailedDedupe = makeFencedSQL(failUpdate, "o.id = $4", "o.id = $4 AND o.lease_token = $5")

	failClearUpdate := fmt.Sprintf(`
		UPDATE %s AS o
		SET status = $1, retry_count = retry_count + 1, last_error = $2,
		    scheduled_at = $3, next_retry_at = $3, locked_until = NULL, lease_token = NULL,
		    dedupe_key = NULL`, s.tableName)
	s.queries.markFailedClearDedupe = makeFencedSQL(failClearUpdate, "o.id = $4", "o.id = $4 AND o.lease_token = $5")

	reschedUpdate := fmt.Sprintf(`
		UPDATE %s AS o
		SET status = 'PENDING', last_error = $1,
		    scheduled_at = $2, next_retry_at = $2, locked_until = NULL, lease_token = NULL,
		    dedupe_key = %s`, s.tableName, dedupeClearExpr)
	s.queries.rescheduleDedupe = makeFencedSQL(reschedUpdate, "o.id = $3", "o.id = $3 AND o.lease_token = $4")

	reschedClearUpdate := fmt.Sprintf(`
		UPDATE %s AS o
		SET status = 'PENDING', last_error = $1,
		    scheduled_at = $2, next_retry_at = $2, locked_until = NULL, lease_token = NULL,
		    dedupe_key = NULL`, s.tableName)
	s.queries.rescheduleClearDedupe = makeFencedSQL(reschedClearUpdate, "o.id = $3", "o.id = $3 AND o.lease_token = $4")
}

func buildDedupeInsertSQL(tableName string) string {
	return fmt.Sprintf(`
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
			retry_count    = 0,
			last_error     = NULL,
			max_retries    = EXCLUDED.max_retries,
			scheduled_at   = EXCLUDED.scheduled_at,
			next_retry_at  = EXCLUDED.next_retry_at
	`, tableName)
}

// Enqueue persists event using the store's default database operator.
func (s *Store) Enqueue(ctx context.Context, event outbox.Event) error {
	return s.Insert(ctx, s.db, event)
}

// Insert persists an outbox event using op (typically an active pgx.Tx) or the store's default db when op is nil.
// When WithDedupeKeySupport(true) is configured and event.DedupeKey is non-empty, pending events sharing
// the same dedupe_key are atomically coalesced via ON CONFLICT DO UPDATE. Passing a non-empty event.DedupeKey
// while WithDedupeKeySupport(false) (the default) fails closed with ErrDedupeKeyDisabled.
func (s *Store) Insert(ctx context.Context, op DBOperator, event outbox.Event) error {
	if op == nil {
		op = s.db
	}
	if event.DedupeKey != "" && !s.dedupeKeySupport {
		return ErrDedupeKeyDisabled
	}
	event = outbox.NormalizeEvent(event, time.Now())

	// Pass payload as json.RawMessage (not []byte) so pgx/v5 encodes valid JSON text
	// rather than hex bytea under pgx.QueryExecModeSimpleProtocol (e.g., PgBouncer).
	payloadArg := json.RawMessage(event.Payload)

	if s.dedupeKeySupport && event.DedupeKey != "" {
		if _, err := op.Exec(ctx, s.queries.insertDedupe,
			event.ID, event.AggregateType, event.AggregateID, event.EventType, event.DedupeKey,
			payloadArg, event.Status, event.RetryCount, event.MaxRetries,
			event.ScheduledAt, event.NextRetryAt, event.CreatedAt,
		); err != nil {
			return fmt.Errorf("outbox/pgstore: failed to insert outbox event: %w", err)
		}
		return nil
	}

	if _, err := op.Exec(ctx, s.queries.insert,
		event.ID,
		event.AggregateType,
		event.AggregateID,
		event.EventType,
		payloadArg,
		event.Status,
		event.RetryCount,
		event.MaxRetries,
		event.ScheduledAt,
		event.NextRetryAt,
		event.CreatedAt,
	); err != nil {
		return fmt.Errorf("outbox/pgstore: failed to insert outbox event: %w", err)
	}
	return nil
}

const savepointRollbackTimeout = 5 * time.Second

func execFencedOn(ctx context.Context, op DBOperator, opErrPrefix string, q fencedSQL, baseArgs []any, leaseToken []uuid.UUID) error {
	query := q.unfenced
	args := baseArgs
	if len(leaseToken) > 0 && leaseToken[0] != uuid.Nil {
		query = q.fenced
		args = append(append([]any(nil), baseArgs...), leaseToken[0])
	}
	tag, err := op.Exec(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", opErrPrefix, err)
	}
	if tag.RowsAffected() == 0 {
		return outbox.ErrLeaseExpired
	}
	return nil
}

func (s *Store) execFenced(ctx context.Context, opErrPrefix string, q fencedSQL, baseArgs []any, leaseToken []uuid.UUID) error {
	return execFencedOn(ctx, s.db, opErrPrefix, q, baseArgs, leaseToken)
}

// FetchPendingBatch atomically claims up to limit ready outbox events via SELECT ... FOR UPDATE SKIP LOCKED.
// When WithDedupeKeySupport(true) is enabled, it also scans COALESCE(dedupe_key, ”) into Event.DedupeKey.
func (s *Store) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	if limit <= 0 {
		limit = 50
	}

	rows, err := s.db.Query(ctx, s.queries.fetch, limit)
	if err != nil {
		return nil, fmt.Errorf("outbox/pgstore: failed to fetch pending outbox events: %w", err)
	}
	defer rows.Close()

	var events []outbox.Event
	for rows.Next() {
		var e outbox.Event
		var lastErr *string
		var publishedAt *time.Time
		var lockedUntil *time.Time
		var leaseToken *uuid.UUID

		var scanErr error
		if s.dedupeKeySupport {
			scanErr = rows.Scan(
				&e.ID, &e.AggregateType, &e.AggregateID, &e.EventType, &e.DedupeKey,
				&e.Payload, &e.RetryCount, &e.MaxRetries, &e.Status,
				&lockedUntil, &e.CreatedAt, &publishedAt, &lastErr, &leaseToken,
			)
		} else {
			scanErr = rows.Scan(
				&e.ID, &e.AggregateType, &e.AggregateID, &e.EventType,
				&e.Payload, &e.RetryCount, &e.MaxRetries, &e.Status,
				&lockedUntil, &e.CreatedAt, &publishedAt, &lastErr, &leaseToken,
			)
		}
		if scanErr != nil {
			return nil, fmt.Errorf("outbox/pgstore: failed to scan outbox event: %w", scanErr)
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

// ErrInvalidRetention is returned by PrunePublished for a non-positive retention.
var ErrInvalidRetention = errors.New("outbox/pgstore: retention must be positive")

// PrunePublished deletes PUBLISHED rows whose published_at is older than
// retention, at most limit rows per call (limit <= 0 means 10,000), and returns
// how many it deleted. Published rows are otherwise kept forever; run this from
// a scheduled job, calling it again while it returns limit. Apply
// outbox/ddl/004_outbox_published_prune_index.sql first so each batch reads the
// partial index on published_at instead of scanning every published row.
func (s *Store) PrunePublished(ctx context.Context, retention time.Duration, limit int) (int64, error) {
	if retention <= 0 {
		return 0, ErrInvalidRetention
	}
	if limit <= 0 {
		limit = 10_000
	}
	tag, err := s.db.Exec(ctx, s.queries.prunePublished, retention.Seconds(), limit)
	if err != nil {
		return 0, fmt.Errorf("outbox/pgstore: failed to prune published outbox events: %w", err)
	}
	return tag.RowsAffected(), nil
}

// MarkPublished marks the event as StatusPublished with optional strict lease_token fencing.
func (s *Store) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	return s.execFenced(ctx, "outbox/pgstore: failed to mark outbox event as published", s.queries.markPublished, []any{id}, leaseToken)
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func execFencedInSavepoint(
	ctx context.Context,
	tx pgx.Tx,
	opErrPrefix string,
	primary, fallback fencedSQL,
	baseArgs []any,
	leaseToken []uuid.UUID,
) error {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%s: begin savepoint: %w", opErrPrefix, err)
	}
	err = execFencedOn(ctx, sp, opErrPrefix, primary, baseArgs, leaseToken)
	if err == nil {
		if commitErr := sp.Commit(ctx); commitErr != nil {
			return fmt.Errorf("%s: release savepoint: %w", opErrPrefix, commitErr)
		}
		return nil
	}
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), savepointRollbackTimeout)
	rbErr := sp.Rollback(rbCtx)
	cancel()
	if rbErr != nil {
		return errors.Join(err, fmt.Errorf("%s: rollback savepoint: %w", opErrPrefix, rbErr))
	}
	if isUniqueViolation(err) {
		return execFencedOn(ctx, tx, opErrPrefix, fallback, baseArgs, leaseToken)
	}
	return err
}

func (s *Store) execFencedWithDedupeFallback(
	ctx context.Context,
	opErrPrefix string,
	primary, fallback fencedSQL,
	baseArgs []any,
	leaseToken []uuid.UUID,
) error {
	if tx, ok := s.db.(pgx.Tx); ok {
		return execFencedInSavepoint(ctx, tx, opErrPrefix, primary, fallback, baseArgs, leaseToken)
	}
	err := s.execFenced(ctx, opErrPrefix, primary, baseArgs, leaseToken)
	if isUniqueViolation(err) {
		return s.execFenced(ctx, opErrPrefix, fallback, baseArgs, leaseToken)
	}
	return err
}

// MarkFailed increments retry_count and transitions the event to StatusPending or StatusDeadLetter.
// When WithDedupeKeySupport(true) is enabled and finalFail is false, any conflicting dedupe_key
// already held by a newer pending event is cleared to NULL (with an automatic SQLSTATE 23505 retry
// fallback for PostgreSQL READ COMMITTED races) to prevent retry livelocks.
func (s *Store) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	const errPrefix = "outbox/pgstore: failed to update failed outbox event"
	if s.dedupeKeySupport && !finalFail {
		return s.execFencedWithDedupeFallback(
			ctx,
			errPrefix,
			s.queries.markFailedDedupe,
			s.queries.markFailedClearDedupe,
			[]any{outbox.StatusPending, lastErr, nextRetry, id},
			leaseToken,
		)
	}
	newStatus := outbox.StatusPending
	if finalFail {
		newStatus = outbox.StatusDeadLetter
	}
	return s.execFenced(ctx, errPrefix, s.queries.markFailed, []any{newStatus, lastErr, nextRetry, id}, leaseToken)
}

// Reschedule returns the event to StatusPending at nextAttemptAt without incrementing retry_count.
// When WithDedupeKeySupport(true) is enabled, any conflicting dedupe_key already held by a newer
// pending event is cleared to NULL (with an automatic SQLSTATE 23505 retry fallback for PostgreSQL
// READ COMMITTED races) to prevent deferral livelocks.
func (s *Store) Reschedule(ctx context.Context, id uuid.UUID, nextAttemptAt time.Time, reason string, leaseToken ...uuid.UUID) error {
	const errPrefix = "outbox/pgstore: failed to reschedule outbox event"
	if s.dedupeKeySupport {
		return s.execFencedWithDedupeFallback(
			ctx,
			errPrefix,
			s.queries.rescheduleDedupe,
			s.queries.rescheduleClearDedupe,
			[]any{reason, nextAttemptAt, id},
			leaseToken,
		)
	}
	return s.execFenced(ctx, errPrefix, s.queries.reschedule, []any{reason, nextAttemptAt, id}, leaseToken)
}
