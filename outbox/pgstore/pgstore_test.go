package pgstore_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/outbox"
	"github.com/abeta-dev/go-app-kit/outbox/pgstore"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockDB struct {
	execFunc  func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	queryFunc func(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func (m *mockDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if m.execFunc != nil {
		return m.execFunc(ctx, sql, args...)
	}
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

func (m *mockDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if m.queryFunc != nil {
		return m.queryFunc(ctx, sql, args...)
	}
	return &mockRows{}, nil
}

func (m *mockDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return nil
}

type mockRows struct {
	data    [][]any
	idx     int
	scanErr error
	iterErr error
}

func (r *mockRows) Close()                                       {}
func (r *mockRows) Err() error                                   { return r.iterErr }
func (r *mockRows) CommandTag() pgconn.CommandTag                { return pgconn.NewCommandTag("SELECT") }
func (r *mockRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *mockRows) Next() bool {
	if r.idx < len(r.data) {
		r.idx++
		return true
	}
	return false
}
func (r *mockRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	row := r.data[r.idx-1]
	*(dest[0].(*uuid.UUID)) = row[0].(uuid.UUID)
	*(dest[1].(*string)) = row[1].(string)
	*(dest[2].(*string)) = row[2].(string)
	*(dest[3].(*string)) = row[3].(string)
	offset := 0
	if len(dest) == 14 {
		*(dest[4].(*string)) = row[4].(string)
		offset = 1
	}
	*(dest[4+offset].(*[]byte)) = row[4+offset].([]byte)
	*(dest[5+offset].(*int)) = row[5+offset].(int)
	*(dest[6+offset].(*int)) = row[6+offset].(int)
	*(dest[7+offset].(*outbox.Status)) = row[7+offset].(outbox.Status)
	*(dest[8+offset].(**time.Time)) = row[8+offset].(*time.Time)
	*(dest[9+offset].(*time.Time)) = row[9+offset].(time.Time)
	*(dest[10+offset].(**time.Time)) = row[10+offset].(*time.Time)
	*(dest[11+offset].(**string)) = row[11+offset].(*string)
	*(dest[12+offset].(**uuid.UUID)) = row[12+offset].(*uuid.UUID)
	return nil
}
func (r *mockRows) Values() ([]any, error) { return nil, nil }
func (r *mockRows) RawValues() [][]byte    { return nil }
func (r *mockRows) Conn() *pgx.Conn        { return nil }
func (r *mockRows) TypeMap() *pgtype.Map   { return nil }

func TestNewStore_ValidationAndOptions(t *testing.T) {
	_, err := pgstore.NewStore(nil)
	assert.ErrorIs(t, err, pgstore.ErrMissingDB)

	db := &mockDB{}
	_, err = pgstore.NewStore(db, pgstore.WithTableName("outbox; DROP TABLE x"))
	assert.ErrorIs(t, err, outbox.ErrInvalidTableName)

	s, err := pgstore.NewStore(
		db,
		nil,
		pgstore.WithTableName("billing.outbox_events"),
		pgstore.WithLeaseDuration(2*time.Second),  // clamped to 5s
		pgstore.WithLeaseDuration(45*time.Second), // valid >= 5s
		pgstore.WithDedupeKeySupport(true),
	)
	require.NoError(t, err)
	require.NotNil(t, s)
	assert.Equal(t, 45*time.Second, s.LeaseDuration())

	// NewRelay validates pgstore.Store.LeaseDuration() > PublishTimeout and SQL uses exact milliseconds
	shortPG, err := pgstore.NewStore(db, pgstore.WithLeaseDuration(5*time.Second))
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, shortPG.LeaseDuration())
	_, err = outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     shortPG,
		PublishTimeout: 5 * time.Second,
		Publisher:      outbox.PublisherFunc(func(context.Context, outbox.Event) error { return nil }),
	})
	assert.ErrorIs(t, err, outbox.ErrInvalidLeaseDuration)

	var fracFetchSQL string
	fracDB := &mockDB{
		queryFunc: func(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
			fracFetchSQL = sql
			return &mockRows{}, nil
		},
	}
	fracPG, err := pgstore.NewStore(fracDB, pgstore.WithLeaseDuration(5500*time.Millisecond+500*time.Nanosecond))
	require.NoError(t, err)
	assert.Equal(t, 5500*time.Millisecond, fracPG.LeaseDuration())
	_, err = fracPG.FetchPendingBatch(context.Background(), 1)
	require.NoError(t, err)
	assert.Contains(t, fracFetchSQL, "INTERVAL '5500 milliseconds'")
}

func TestStore_InsertEnqueueAndDedupe(t *testing.T) {
	ctx := context.Background()
	var queries []string
	var capturedArgs [][]any
	var execErr error

	db := &mockDB{
		execFunc: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			queries = append(queries, sql)
			capturedArgs = append(capturedArgs, append([]any(nil), args...))
			if execErr != nil {
				return pgconn.CommandTag{}, execErr
			}
			return pgconn.NewCommandTag("INSERT 0 1"), nil
		},
	}

	s, err := pgstore.NewStore(db, pgstore.WithTableName("app.outbox_events"), pgstore.WithDedupeKeySupport(true))
	require.NoError(t, err)

	// 1. Standard Insert via Enqueue (no DedupeKey, zero ID/Status/Times normalized)
	require.NoError(t, s.Enqueue(ctx, outbox.Event{
		AggregateType: "Invoice",
		AggregateID:   "INV-1",
		EventType:     "InvoiceIssued",
		Payload:       []byte(`{"ok":true}`),
	}))
	assert.Contains(t, queries[0], "INSERT INTO app.outbox_events (")
	assert.NotContains(t, queries[0], "ON CONFLICT")
	_, okRawStd := capturedArgs[0][4].(json.RawMessage)
	assert.True(t, okRawStd, "standard Insert must pass json.RawMessage for PgBouncer QueryExecModeSimpleProtocol")

	// 2. DedupeKey Insert with nil op falls back to s.db and emits ON CONFLICT upsert
	require.NoError(t, s.Insert(ctx, nil, outbox.Event{
		AggregateType: "Digest",
		AggregateID:   "U-1",
		EventType:     "OfflineDigest",
		DedupeKey:     "digest:u-1",
		Payload:       []byte(`{"n":2}`),
	}))
	assert.Contains(t, queries[1], "ON CONFLICT (dedupe_key)")
	assert.Contains(t, queries[1], "retry_count    = 0")
	assert.Contains(t, queries[1], "last_error     = NULL")
	_, okRawDedupe := capturedArgs[1][5].(json.RawMessage)
	assert.True(t, okRawDedupe, "dedupe Insert must pass json.RawMessage for PgBouncer QueryExecModeSimpleProtocol")

	// 3. Exec errors (standard Insert & DedupeKey upsert) consistently carry "outbox/pgstore: " prefix
	execErr = errors.New("insert boom")
	err = s.Enqueue(ctx, outbox.Event{EventType: "Fail"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outbox/pgstore: failed to insert outbox event")

	err = s.Enqueue(ctx, outbox.Event{EventType: "FailDedupe", DedupeKey: "digest:fail"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outbox/pgstore: failed to insert outbox event")

	// 4. Non-empty DedupeKey fails closed with ErrDedupeKeyDisabled when WithDedupeKeySupport(true) is off
	execErr = nil
	plainStore, err := pgstore.NewStore(db)
	require.NoError(t, err)
	err = plainStore.Enqueue(ctx, outbox.Event{EventType: "NeedsDedupe", DedupeKey: "digest:u-1"})
	assert.ErrorIs(t, err, pgstore.ErrDedupeKeyDisabled)
}

func TestStore_FetchPendingBatch(t *testing.T) {
	ctx := context.Background()
	id := uuid.New()
	tok := uuid.New()
	now := time.Now().UTC()
	lockedUntil := now.Add(time.Minute)
	lastErr := "previous timeout"

	db := &mockDB{
		queryFunc: func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
			return &mockRows{
				data: [][]any{
					{id, "Order", "O-1", "Created", []byte(`{}`), 1, 5, outbox.StatusProcessing, &lockedUntil, now, (*time.Time)(nil), &lastErr, &tok},
				},
			}, nil
		},
	}

	s, err := pgstore.NewStore(db)
	require.NoError(t, err)

	// limit <= 0 defaults to 50
	evts, err := s.FetchPendingBatch(ctx, 0)
	require.NoError(t, err)
	require.Len(t, evts, 1)
	assert.Equal(t, id, evts[0].ID)
	assert.Equal(t, "previous timeout", evts[0].LastError)
	assert.Equal(t, tok, *evts[0].LeaseToken)

	// Query error
	db.queryFunc = func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
		return nil, errors.New("query failed")
	}
	_, err = s.FetchPendingBatch(ctx, 10)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to fetch pending outbox events")

	// Scan error
	db.queryFunc = func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
		return &mockRows{data: [][]any{{}}, scanErr: errors.New("scan mismatch")}, nil
	}
	_, err = s.FetchPendingBatch(ctx, 10)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to scan outbox event")

	// Rows iteration error
	db.queryFunc = func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
		return &mockRows{iterErr: errors.New("stream broken")}, nil
	}
	_, err = s.FetchPendingBatch(ctx, 10)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "row iteration error")
}

func TestStore_MarkPublishedFailedAndReschedule(t *testing.T) {
	ctx := context.Background()
	var queries []string
	var rowsAffected int64 = 1
	var execErr error

	db := &mockDB{
		execFunc: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			queries = append(queries, sql)
			if execErr != nil {
				return pgconn.CommandTag{}, execErr
			}
			return pgconn.NewCommandTag(fmt.Sprintf("UPDATE %d", rowsAffected)), nil
		},
	}

	s, err := pgstore.NewStore(db)
	require.NoError(t, err)

	id := uuid.New()
	tok := uuid.New()
	next := time.Now().UTC().Add(time.Minute)

	require.NoError(t, s.MarkPublished(ctx, id, tok))
	assert.Contains(t, queries[0], "lease_token = $2")

	require.NoError(t, s.MarkPublished(ctx, id))
	assert.Contains(t, queries[1], "WHERE id = $1")

	require.NoError(t, s.MarkFailed(ctx, id, "err", next, false, tok))
	assert.Contains(t, queries[2], "retry_count = retry_count + 1")

	require.NoError(t, s.MarkFailed(ctx, id, "fatal", next, true))
	assert.Contains(t, queries[3], "WHERE id = $4")

	require.NoError(t, s.Reschedule(ctx, id, next, "quiet", tok))
	assert.Contains(t, queries[4], "lease_token = $4")
	assert.NotContains(t, strings.ToLower(queries[4]), "retry_count")

	require.NoError(t, s.Reschedule(ctx, id, next, "quiet"))
	assert.Contains(t, queries[5], "WHERE id = $3")

	rowsAffected = 0
	assert.ErrorIs(t, s.MarkPublished(ctx, id, tok), outbox.ErrLeaseExpired)

	rowsAffected = 1
	execErr = errors.New("pg timeout")
	err = s.Reschedule(ctx, id, next, "quiet")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to reschedule outbox event")
}

func TestStore_DedupeKeySupport_FetchRetryAndReschedule(t *testing.T) {
	ctx := context.Background()
	id := uuid.New()
	tok := uuid.New()
	now := time.Now().UTC()
	lockedUntil := now.Add(time.Minute)
	lastErr := "prev failure"

	var fetchSQL string
	var execQueries []string
	var rowsAffected int64 = 1
	var execErr error

	db := &mockDB{
		queryFunc: func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
			fetchSQL = sql
			return &mockRows{
				data: [][]any{
					{id, "Digest", "U-1", "OfflineDigest", "digest:u-1", []byte(`{"n":1}`), 1, 5, outbox.StatusProcessing, &lockedUntil, now, (*time.Time)(nil), &lastErr, &tok},
				},
			}, nil
		},
		execFunc: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			execQueries = append(execQueries, sql)
			if execErr != nil {
				return pgconn.CommandTag{}, execErr
			}
			return pgconn.NewCommandTag(fmt.Sprintf("UPDATE %d", rowsAffected)), nil
		},
	}

	s, err := pgstore.NewStore(db, pgstore.WithTableName("app.outbox_events"), pgstore.WithDedupeKeySupport(true))
	require.NoError(t, err)

	// 1. FetchPendingBatch with dedupeKeySupport scans COALESCE(dedupe_key, '') into Event.DedupeKey
	evts, err := s.FetchPendingBatch(ctx, 0)
	require.NoError(t, err)
	require.Len(t, evts, 1)
	assert.Contains(t, fetchSQL, "COALESCE(dedupe_key, '')")
	assert.Equal(t, "digest:u-1", evts[0].DedupeKey)
	assert.Equal(t, "prev failure", evts[0].LastError)

	// Query / Scan / Rows.Err paths for dedupe fetch
	db.queryFunc = func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
		return nil, errors.New("query boom")
	}
	_, err = s.FetchPendingBatch(ctx, 10)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outbox/pgstore: failed to fetch pending outbox events")

	db.queryFunc = func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
		return &mockRows{data: [][]any{{}}, scanErr: errors.New("scan boom")}, nil
	}
	_, err = s.FetchPendingBatch(ctx, 10)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outbox/pgstore: failed to scan outbox event")

	db.queryFunc = func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
		return &mockRows{iterErr: errors.New("iter boom")}, nil
	}
	_, err = s.FetchPendingBatch(ctx, 10)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outbox/pgstore: row iteration error")

	// 2. Non-final MarkFailed clears conflicting dedupe_key via EXISTS subquery (prevents SQLSTATE 23505)
	next := now.Add(time.Minute)
	require.NoError(t, s.MarkFailed(ctx, id, "tmp", next, false, tok))
	assert.Contains(t, execQueries[0], "UPDATE app.outbox_events AS o")
	assert.Contains(t, execQueries[0], "o2.dedupe_key = o.dedupe_key")
	assert.Contains(t, execQueries[0], "o.lease_token = $5")

	require.NoError(t, s.MarkFailed(ctx, id, "tmp", next, false))
	assert.Contains(t, execQueries[1], "WHERE o.id = $4")

	// Final MarkFailed (DEAD_LETTER) delegates without dedupe conflict check
	require.NoError(t, s.MarkFailed(ctx, id, "fatal", next, true, tok))
	assert.NotContains(t, execQueries[2], "o2.dedupe_key")

	// 3. Reschedule clears conflicting dedupe_key via EXISTS subquery
	require.NoError(t, s.Reschedule(ctx, id, next, "quiet hours", tok))
	assert.Contains(t, execQueries[3], "o2.dedupe_key = o.dedupe_key")
	assert.Contains(t, execQueries[3], "o.lease_token = $4")

	require.NoError(t, s.Reschedule(ctx, id, next, "quiet hours"))
	assert.Contains(t, execQueries[4], "WHERE o.id = $3")

	// 4. Lease expired & DB error on dedupe execFenced path
	rowsAffected = 0
	assert.ErrorIs(t, s.Reschedule(ctx, id, next, "quiet", tok), outbox.ErrLeaseExpired)

	rowsAffected = 1
	execErr = errors.New("db failed")
	err = s.MarkFailed(ctx, id, "tmp", next, false, tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outbox/pgstore: failed to update failed outbox event")

	// 5. SQLSTATE 23505 (READ COMMITTED TOCTOU race) retries immediately with dedupe_key = NULL while preserving lease fencing
	execErr = nil
	execQueries = nil
	attempt := 0
	db.execFunc = func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
		execQueries = append(execQueries, sql)
		attempt++
		if attempt == 1 {
			return pgconn.CommandTag{}, &pgconn.PgError{Code: "23505", ConstraintName: "idx_outbox_pending_dedupe_key"}
		}
		return pgconn.NewCommandTag("UPDATE 1"), nil
	}
	require.NoError(t, s.MarkFailed(ctx, id, "race", next, false, tok))
	require.Len(t, execQueries, 2)
	assert.Contains(t, execQueries[0], "o2.dedupe_key = o.dedupe_key")
	assert.Contains(t, execQueries[1], "dedupe_key = NULL")
	assert.Contains(t, execQueries[1], "o.lease_token = $5")

	execQueries = nil
	attempt = 0
	require.NoError(t, s.Reschedule(ctx, id, next, "quiet race", tok))
	require.Len(t, execQueries, 2)
	assert.Contains(t, execQueries[0], "o2.dedupe_key = o.dedupe_key")
	assert.Contains(t, execQueries[1], "dedupe_key = NULL")
	assert.Contains(t, execQueries[1], "o.lease_token = $4")
}

// mockPGXTx simulates a caller-owned pgx.Tx including real PostgreSQL transaction abort
// semantics (SQLSTATE 25P02 when an error occurs outside a rolled-back SAVEPOINT).
type mockPGXTx struct {
	pgx.Tx
	aborted     bool
	beginErr    error
	commitErr   error
	rollbackErr error
	beginCount  int
	commitCount int
	rollbackCnt int
	execQueries []string
	execFunc    func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func (tx *mockPGXTx) Begin(ctx context.Context) (pgx.Tx, error) {
	tx.beginCount++
	if tx.aborted {
		return nil, &pgconn.PgError{Code: "25P02", Message: "current transaction is aborted"}
	}
	if tx.beginErr != nil {
		return nil, tx.beginErr
	}
	return &mockSavepointTx{parent: tx}, nil
}

func (tx *mockPGXTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if tx.aborted {
		return pgconn.CommandTag{}, &pgconn.PgError{Code: "25P02", Message: "current transaction is aborted"}
	}
	tx.execQueries = append(tx.execQueries, sql)
	tag, err := tx.execFunc(ctx, sql, args...)
	if err != nil {
		tx.aborted = true
	}
	return tag, err
}

type mockSavepointTx struct {
	pgx.Tx
	parent  *mockPGXTx
	aborted bool
}

func (sp *mockSavepointTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if sp.aborted || sp.parent.aborted {
		return pgconn.CommandTag{}, &pgconn.PgError{Code: "25P02", Message: "current transaction is aborted"}
	}
	sp.parent.execQueries = append(sp.parent.execQueries, sql)
	tag, err := sp.parent.execFunc(ctx, sql, args...)
	if err != nil {
		sp.aborted = true
	}
	return tag, err
}

func (sp *mockSavepointTx) Commit(ctx context.Context) error {
	sp.parent.commitCount++
	if sp.aborted {
		return &pgconn.PgError{Code: "25P02", Message: "savepoint is aborted"}
	}
	return sp.parent.commitErr
}

func (sp *mockSavepointTx) Rollback(ctx context.Context) error {
	sp.parent.rollbackCnt++
	if sp.parent.rollbackErr != nil {
		sp.parent.aborted = true
		return sp.parent.rollbackErr
	}
	sp.aborted = false
	return nil
}

func TestStore_DedupeSavepointInsideCallerTx(t *testing.T) {
	ctx := context.Background()
	id := uuid.New()
	tok := uuid.New()
	next := time.Now().UTC().Add(time.Minute)

	// 1. SQLSTATE 23505 on primary UPDATE inside caller pgx.Tx rolls back ONLY the SAVEPOINT,
	// executes fallback dedupe_key = NULL on the healthy outer tx, and leaves outer tx un-aborted (no 25P02)!
	for _, op := range []string{"MarkFailed", "Reschedule"} {
		t.Run("Recover23505_"+op, func(t *testing.T) {
			attempt := 0
			tx := &mockPGXTx{
				execFunc: func(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
					attempt++
					if attempt == 1 {
						return pgconn.CommandTag{}, &pgconn.PgError{Code: "23505", ConstraintName: "idx_outbox_pending_dedupe_key"}
					}
					return pgconn.NewCommandTag("UPDATE 1"), nil
				},
			}
			s, err := pgstore.NewStore(tx, pgstore.WithDedupeKeySupport(true))
			require.NoError(t, err)

			if op == "MarkFailed" {
				require.NoError(t, s.MarkFailed(ctx, id, "race", next, false, tok))
			} else {
				require.NoError(t, s.Reschedule(ctx, id, next, "quiet race", tok))
			}
			assert.False(t, tx.aborted, "outer caller pgx.Tx must NOT be aborted (no SQLSTATE 25P02)")
			assert.Equal(t, 1, tx.beginCount)
			assert.Equal(t, 0, tx.commitCount)
			assert.Equal(t, 1, tx.rollbackCnt)
			require.Len(t, tx.execQueries, 2)
			assert.Contains(t, tx.execQueries[0], "o2.dedupe_key = o.dedupe_key")
			assert.Contains(t, tx.execQueries[1], "dedupe_key = NULL")

			// Subsequent caller SQL on the same outer pgx.Tx succeeds without 25P02!
			_, err = tx.Exec(ctx, "SELECT 1")
			require.NoError(t, err)
		})
	}

	// 2. Happy path inside caller pgx.Tx releases savepoint via Commit.
	happyTx := &mockPGXTx{
		execFunc: func(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
			return pgconn.NewCommandTag("UPDATE 1"), nil
		},
	}
	happyStore, err := pgstore.NewStore(happyTx, pgstore.WithDedupeKeySupport(true))
	require.NoError(t, err)
	require.NoError(t, happyStore.MarkFailed(ctx, id, "ok", next, false, tok))
	assert.Equal(t, 1, happyTx.beginCount)
	assert.Equal(t, 1, happyTx.commitCount)
	assert.Equal(t, 0, happyTx.rollbackCnt)
	assert.False(t, happyTx.aborted)

	// 3. Savepoint Begin error, Commit error, Rollback error, ErrLeaseExpired, and non-23505 DB error.
	beginErr := errors.New("savepoint begin failed")
	txBeginFail := &mockPGXTx{beginErr: beginErr}
	sBeginFail, _ := pgstore.NewStore(txBeginFail, pgstore.WithDedupeKeySupport(true))
	errBegin := sBeginFail.MarkFailed(ctx, id, "x", next, false, tok)
	assert.ErrorIs(t, errBegin, beginErr)
	assert.Contains(t, errBegin.Error(), "begin savepoint")

	commitErr := errors.New("release savepoint failed")
	txCommitFail := &mockPGXTx{
		commitErr: commitErr,
		execFunc: func(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
			return pgconn.NewCommandTag("UPDATE 1"), nil
		},
	}
	sCommitFail, _ := pgstore.NewStore(txCommitFail, pgstore.WithDedupeKeySupport(true))
	errCommit := sCommitFail.MarkFailed(ctx, id, "x", next, false, tok)
	assert.ErrorIs(t, errCommit, commitErr)
	assert.Contains(t, errCommit.Error(), "release savepoint")

	rbErr := errors.New("rollback savepoint failed")
	txRBFail := &mockPGXTx{
		rollbackErr: rbErr,
		execFunc: func(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
			return pgconn.CommandTag{}, &pgconn.PgError{Code: "23505"}
		},
	}
	sRBFail, _ := pgstore.NewStore(txRBFail, pgstore.WithDedupeKeySupport(true))
	joinedErr := sRBFail.MarkFailed(ctx, id, "x", next, false, tok)
	assert.ErrorIs(t, joinedErr, rbErr)
	assert.Contains(t, joinedErr.Error(), "rollback savepoint")
	var primaryPgErr *pgconn.PgError
	require.ErrorAs(t, joinedErr, &primaryPgErr)
	assert.Equal(t, "23505", primaryPgErr.Code)
	assert.Len(t, txRBFail.execQueries, 1, "must not run fallback after savepoint rollback error")

	// ErrLeaseExpired and non-23505 DB errors roll back savepoint cleanly without running fallback,
	// preserving caller tx usability (tx.aborted == false).
	txLeaseExp := &mockPGXTx{
		execFunc: func(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		},
	}
	sLeaseExp, _ := pgstore.NewStore(txLeaseExp, pgstore.WithDedupeKeySupport(true))
	assert.ErrorIs(t, sLeaseExp.Reschedule(ctx, id, next, "stale", tok), outbox.ErrLeaseExpired)
	assert.Equal(t, 1, txLeaseExp.rollbackCnt)
	assert.False(t, txLeaseExp.aborted)

	serializationErr := &pgconn.PgError{Code: "40001", Message: "could not serialize access"}
	txNonUnique := &mockPGXTx{
		execFunc: func(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
			return pgconn.CommandTag{}, serializationErr
		},
	}
	sNonUnique, _ := pgstore.NewStore(txNonUnique, pgstore.WithDedupeKeySupport(true))
	errNonUnique := sNonUnique.MarkFailed(ctx, id, "x", next, false, tok)
	var gotNonUnique *pgconn.PgError
	require.ErrorAs(t, errNonUnique, &gotNonUnique)
	assert.Equal(t, "40001", gotNonUnique.Code)
	assert.Equal(t, 1, txNonUnique.rollbackCnt)
	assert.False(t, txNonUnique.aborted)
	assert.Len(t, txNonUnique.execQueries, 1, "non-23505 DB error must not invoke dedupe-clearing fallback")
}

func TestStore_PrunePublished(t *testing.T) {
	ctx := context.Background()
	var gotSQL string
	var gotArgs []any
	var execErr error
	db := &mockDB{
		execFunc: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			gotSQL, gotArgs = sql, args
			if execErr != nil {
				return pgconn.CommandTag{}, execErr
			}
			return pgconn.NewCommandTag("DELETE 7"), nil
		},
	}
	s, err := pgstore.NewStore(db)
	require.NoError(t, err)

	n, err := s.PrunePublished(ctx, 72*time.Hour, 500)
	require.NoError(t, err)
	assert.Equal(t, int64(7), n)
	assert.Contains(t, gotSQL, "status = 'PUBLISHED'")
	assert.Contains(t, gotSQL, "FOR UPDATE SKIP LOCKED")
	assert.Equal(t, []any{float64(72 * 3600), 500}, gotArgs)

	_, err = s.PrunePublished(ctx, time.Hour, 0)
	require.NoError(t, err)
	assert.Equal(t, 10_000, gotArgs[1])

	gotSQL = ""
	for _, retention := range []time.Duration{0, -time.Second} {
		n, err = s.PrunePublished(ctx, retention, 10)
		assert.ErrorIs(t, err, pgstore.ErrInvalidRetention, "retention %v", retention)
		assert.Zero(t, n)
		assert.Empty(t, gotSQL, "retention %v must be rejected before any query runs", retention)
	}

	custom, err := pgstore.NewStore(db, pgstore.WithTableName("tenant_outbox"))
	require.NoError(t, err)
	_, err = custom.PrunePublished(ctx, time.Hour, 10)
	require.NoError(t, err)
	assert.Contains(t, gotSQL, "DELETE FROM tenant_outbox WHERE id IN (")
	assert.Contains(t, gotSQL, "SELECT id FROM tenant_outbox")

	execErr = errors.New("pg down")
	_, err = s.PrunePublished(ctx, time.Hour, 10)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to prune published outbox events")
}
