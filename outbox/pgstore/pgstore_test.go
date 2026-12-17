package pgstore_test

import (
	"context"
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
	*(dest[4].(*[]byte)) = row[4].([]byte)
	*(dest[5].(*int)) = row[5].(int)
	*(dest[6].(*int)) = row[6].(int)
	*(dest[7].(*outbox.Status)) = row[7].(outbox.Status)
	*(dest[8].(**time.Time)) = row[8].(*time.Time)
	*(dest[9].(*time.Time)) = row[9].(time.Time)
	*(dest[10].(**time.Time)) = row[10].(*time.Time)
	*(dest[11].(**string)) = row[11].(*string)
	*(dest[12].(**uuid.UUID)) = row[12].(*uuid.UUID)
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
}

func TestStore_InsertEnqueueAndDedupe(t *testing.T) {
	ctx := context.Background()
	var queries []string
	var execErr error

	db := &mockDB{
		execFunc: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			queries = append(queries, sql)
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

	// 2. DedupeKey Insert with nil op falls back to s.db and emits ON CONFLICT upsert
	require.NoError(t, s.Insert(ctx, nil, outbox.Event{
		AggregateType: "Digest",
		AggregateID:   "U-1",
		EventType:     "OfflineDigest",
		DedupeKey:     "digest:u-1",
		Payload:       []byte(`{"n":2}`),
	}))
	assert.Contains(t, queries[1], "ON CONFLICT (dedupe_key)")

	// 3. Exec errors (standard Insert & DedupeKey upsert)
	execErr = errors.New("insert boom")
	err = s.Enqueue(ctx, outbox.Event{EventType: "Fail"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to insert outbox event")

	err = s.Enqueue(ctx, outbox.Event{EventType: "FailDedupe", DedupeKey: "digest:fail"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outbox/pgstore: failed to insert outbox event")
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
