package outbox_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/outbox"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeferUntil_Contract(t *testing.T) {
	target := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)

	errWithReason := outbox.DeferUntil(target, "quiet hours")
	assert.ErrorIs(t, errWithReason, outbox.ErrDeferred)
	assert.Contains(t, errWithReason.Error(), "quiet hours")

	until, reason, ok := outbox.AsDeferUntil(fmt.Errorf("wrapped: %w", errWithReason))
	require.True(t, ok)
	assert.True(t, until.Equal(target))
	assert.Equal(t, "quiet hours", reason)

	errNoReason := outbox.DeferUntil(target, "")
	assert.Equal(t, "outbox: deferred until 2026-12-18T08:00:00Z", errNoReason.Error())

	_, _, okNil := outbox.AsDeferUntil(nil)
	assert.False(t, okNil)

	_, _, okOther := outbox.AsDeferUntil(errors.New("plain error"))
	assert.False(t, okOther)
}

func TestMemoryStore_EnqueueDedupeLeaseAndReschedule(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clockFn := func() time.Time { return now }

	store := outbox.NewMemoryStore(
		nil,
		outbox.WithMemoryLeaseDuration(30*time.Second),
		outbox.WithMemoryClock(clockFn),
	)

	// Canceled context checks across every method
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	assert.ErrorIs(t, store.Enqueue(canceledCtx, outbox.Event{}), context.Canceled)
	_, err := store.FetchPendingBatch(canceledCtx, 10)
	assert.ErrorIs(t, err, context.Canceled)
	assert.ErrorIs(t, store.MarkPublished(canceledCtx, uuid.New()), context.Canceled)
	assert.ErrorIs(t, store.MarkFailed(canceledCtx, uuid.New(), "e", now, false), context.Canceled)
	assert.ErrorIs(t, store.Reschedule(canceledCtx, uuid.New(), now, "r"), context.Canceled)

	// Enqueue with DedupeKey coalescing
	first := outbox.Event{
		AggregateType: "Digest",
		AggregateID:   "user-1",
		EventType:     "OfflineDigest",
		DedupeKey:     "digest:user-1",
		Payload:       []byte(`{"count":1}`),
		MaxRetries:    3,
	}
	require.NoError(t, store.Enqueue(ctx, first))

	second := outbox.Event{
		AggregateType: "Digest",
		AggregateID:   "user-1",
		EventType:     "OfflineDigest",
		DedupeKey:     "digest:user-1",
		Payload:       []byte(`{"count":2}`),
		MaxRetries:    5,
	}
	require.NoError(t, store.Enqueue(ctx, second))

	all := store.Events()
	require.Len(t, all, 1, "pending events with same DedupeKey must coalesce")
	assert.Equal(t, `{"count":2}`, string(all[0].Payload))
	assert.Equal(t, 5, all[0].MaxRetries)

	// Enqueuing a non-pending event with matching DedupeKey must NOT overwrite the pending event
	nonPending := outbox.Event{
		AggregateType: "Digest",
		AggregateID:   "user-1",
		EventType:     "OfflineDigest",
		DedupeKey:     "digest:user-1",
		Payload:       []byte(`{"count":99}`),
		Status:        outbox.StatusPublished,
		MaxRetries:    5,
	}
	require.NoError(t, store.Enqueue(ctx, nonPending))
	allAfterNonPending := store.Events()
	require.Len(t, allAfterNonPending, 2)
	assert.Equal(t, `{"count":2}`, string(allAfterNonPending[0].Payload))

	// Distinct DedupeKey creates a separate pending event (exercises non-matching dedupe scan)
	distinct := outbox.Event{
		AggregateType: "Digest",
		AggregateID:   "user-2",
		EventType:     "OfflineDigest",
		DedupeKey:     "digest:user-2",
		Payload:       []byte(`{"count":1}`),
		NextRetryAt:   now.Add(15 * time.Minute),
		MaxRetries:    3,
	}
	require.NoError(t, store.Enqueue(ctx, distinct))

	// Enqueue a second event scheduled in the future + an older event to verify sorting & limit
	older := outbox.Event{
		AggregateType: "Order",
		AggregateID:   "ord-old",
		EventType:     "OrderCreated",
		Payload:       []byte(`{"old":true}`),
		CreatedAt:     now.Add(-5 * time.Minute),
		ScheduledAt:   now.Add(-5 * time.Minute),
		NextRetryAt:   now.Add(-5 * time.Minute),
		MaxRetries:    3,
	}
	future := outbox.Event{
		AggregateType: "Order",
		AggregateID:   "ord-future",
		EventType:     "OrderFuture",
		Payload:       []byte(`{}`),
		NextRetryAt:   now.Add(10 * time.Minute),
		MaxRetries:    3,
	}
	require.NoError(t, store.Enqueue(ctx, older))
	require.NoError(t, store.Enqueue(ctx, future))

	// Fetch with limit=1 returns oldest due event first
	batch, err := store.FetchPendingBatch(ctx, 1)
	require.NoError(t, err)
	require.Len(t, batch, 1)
	assert.Equal(t, "ord-old", batch[0].AggregateID)
	require.NotNil(t, batch[0].LeaseToken)

	// Stale lease token rejected across MarkPublished, MarkFailed, Reschedule
	wrongToken := uuid.New()
	assert.ErrorIs(t, store.MarkPublished(ctx, batch[0].ID, wrongToken), outbox.ErrLeaseExpired)
	assert.ErrorIs(t, store.MarkFailed(ctx, batch[0].ID, "err", now, false, wrongToken), outbox.ErrLeaseExpired)
	assert.ErrorIs(t, store.Reschedule(ctx, batch[0].ID, now, "defer", wrongToken), outbox.ErrLeaseExpired)
	assert.ErrorIs(t, store.MarkPublished(ctx, uuid.New()), outbox.ErrLeaseExpired)

	// Reschedule does not increment retry_count
	deferTo := now.Add(2 * time.Minute)
	require.NoError(t, store.Reschedule(ctx, batch[0].ID, deferTo, "quiet hours", *batch[0].LeaseToken))

	// Fetch default limit (limit <= 0 -> 50) gets the coalesced digest event
	batch2, err := store.FetchPendingBatch(ctx, 0)
	require.NoError(t, err)
	require.Len(t, batch2, 1)
	assert.Equal(t, "digest:user-1", batch2[0].DedupeKey)

	// MarkFailed non-final increments retry_count, coalescing a fresh payload resets retry_count/last_error,
	// then final transitions to dead_letter
	require.NoError(t, store.MarkFailed(ctx, batch2[0].ID, "tmp", now, false, *batch2[0].LeaseToken))
	require.NoError(t, store.Enqueue(ctx, outbox.Event{
		AggregateType: "Digest",
		AggregateID:   "user-1",
		EventType:     "OfflineDigest",
		DedupeKey:     "digest:user-1",
		Payload:       []byte(`{"count":3}`),
		MaxRetries:    5,
	}))
	batch3, err := store.FetchPendingBatch(ctx, 10)
	require.NoError(t, err)
	require.Len(t, batch3, 1)
	assert.Equal(t, 0, batch3[0].RetryCount, "coalesced payload must reset stale retry_count")
	assert.Empty(t, batch3[0].LastError, "coalesced payload must clear stale last_error")
	require.NoError(t, store.MarkFailed(ctx, batch3[0].ID, "tmp2", now, false, *batch3[0].LeaseToken))
	batch3b, err := store.FetchPendingBatch(ctx, 10)
	require.NoError(t, err)
	require.Len(t, batch3b, 1)
	assert.Equal(t, 1, batch3b[0].RetryCount)
	require.NoError(t, store.MarkFailed(ctx, batch3b[0].ID, "fatal", now, true, *batch3b[0].LeaseToken))

	// Advance clock to deferTo -> ord-old becomes due with RetryCount still 0
	now = deferTo
	batch4, err := store.FetchPendingBatch(ctx, 10)
	require.NoError(t, err)
	require.Len(t, batch4, 1)
	assert.Equal(t, "ord-old", batch4[0].AggregateID)
	assert.Equal(t, 0, batch4[0].RetryCount)
	require.NoError(t, store.MarkPublished(ctx, batch4[0].ID, *batch4[0].LeaseToken))

	// Verify PublishedAt snapshot cloned cleanly
	finalEvents := store.Events()
	assert.Len(t, finalEvents, 5)
}

func TestRelay_WithDriverAgnosticRelayStore_AndDeferUntil(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	store := outbox.NewMemoryStore(
		outbox.WithMemoryLeaseDuration(30*time.Second),
		outbox.WithMemoryClock(func() time.Time { return now }),
	)

	evt, err := outbox.NewEvent("Notification", "N-1", "EmailDigest", map[string]string{"to": "user@example.com"}, 2)
	require.NoError(t, err)
	evt.ScheduledAt = now
	evt.NextRetryAt = now
	require.NoError(t, store.Enqueue(ctx, *evt))

	deferTo := now.Add(2 * time.Hour)
	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: store,
		Publisher: outbox.PublisherFunc(func(ctx context.Context, e outbox.Event) error {
			return outbox.DeferUntil(deferTo, "recipient quiet hours")
		}),
	})
	require.NoError(t, err)

	count, err := relay.ProcessBatch(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, count)

	events := store.Events()
	require.Len(t, events, 1)
	assert.Equal(t, outbox.StatusPending, events[0].Status)
	assert.Equal(t, 0, events[0].RetryCount, "DeferUntil via Rescheduler must not increment RetryCount")
	assert.Equal(t, "recipient quiet hours", events[0].LastError)
	assert.True(t, events[0].NextRetryAt.Equal(deferTo))

	// Also verify fallback when store does NOT implement Rescheduler (both with and without LeaseToken, zero until & empty reason)
	t.Run("fallback when store does not implement Rescheduler", func(t *testing.T) {
		ev1, _ := outbox.NewEvent("N", "1", "T", map[string]string{"a": "1"})
		ev1.LeaseToken = nil
		ev2, _ := outbox.NewEvent("N", "2", "T", map[string]string{"a": "2"})
		tok := uuid.New()
		ev2.LeaseToken = &tok

		ns := &nilLeaseStore{events: []outbox.Event{*ev1, *ev2}}
		r, err := outbox.NewRelay(outbox.RelayConfig{
			RelayStore: ns,
			Publisher: outbox.PublisherFunc(func(ctx context.Context, e outbox.Event) error {
				return outbox.DeferUntil(time.Time{}, "")
			}),
		})
		require.NoError(t, err)
		processed, err := r.ProcessBatch(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, processed)
		assert.Equal(t, []uuid.UUID{ev1.ID, ev2.ID}, ns.failedIDs)
	})

	// Also verify Rescheduler called without lease token when event.LeaseToken == nil
	t.Run("rescheduler without lease token", func(t *testing.T) {
		ev, _ := outbox.NewEvent("N", "3", "T", map[string]string{"a": "3"})
		ev.LeaseToken = nil
		rs := &nilTokenRescheduleStore{events: []outbox.Event{*ev}}
		r, err := outbox.NewRelay(outbox.RelayConfig{
			RelayStore: rs,
			Publisher: outbox.PublisherFunc(func(ctx context.Context, e outbox.Event) error {
				return outbox.DeferUntil(deferTo, "paused")
			}),
		})
		require.NoError(t, err)
		processed, err := r.ProcessBatch(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, processed)
		assert.Equal(t, []uuid.UUID{ev.ID}, rs.rescheduled)
	})
}

type nilTokenRescheduleStore struct {
	nilLeaseStore
	events      []outbox.Event
	rescheduled []uuid.UUID
}

func (s *nilTokenRescheduleStore) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	return s.events, nil
}

func (s *nilTokenRescheduleStore) Reschedule(ctx context.Context, id uuid.UUID, nextAttemptAt time.Time, reason string, leaseToken ...uuid.UUID) error {
	s.rescheduled = append(s.rescheduled, id)
	return nil
}

func TestPGStore_Reschedule(t *testing.T) {
	ctx := context.Background()
	var queries []string
	var rowsAffected int64 = 1
	var execErr error

	mockOp := &mockDBOperator{
		execFunc: func(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
			queries = append(queries, sql)
			if execErr != nil {
				return pgconn.CommandTag{}, execErr
			}
			return pgconn.NewCommandTag(fmt.Sprintf("UPDATE %d", rowsAffected)), nil
		},
	}

	store := outbox.NewPGStore(mockOp)
	rescheduler, ok := store.(outbox.Rescheduler)
	require.True(t, ok, "legacy pgStore must satisfy outbox.Rescheduler")

	id := uuid.New()
	tok := uuid.New()
	nextAt := time.Now().UTC().Add(time.Hour)

	require.NoError(t, rescheduler.Reschedule(ctx, id, nextAt, "quiet hours", tok))
	assert.Contains(t, queries[0], "lease_token = $4")
	assert.NotContains(t, strings.ToLower(queries[0]), "retry_count")

	require.NoError(t, rescheduler.Reschedule(ctx, id, nextAt, "quiet hours"))
	assert.Contains(t, queries[1], "WHERE id = $3")

	rowsAffected = 0
	assert.ErrorIs(t, rescheduler.Reschedule(ctx, id, nextAt, "quiet hours", tok), outbox.ErrLeaseExpired)

	rowsAffected = 1
	execErr = errors.New("pg down")
	err := rescheduler.Reschedule(ctx, id, nextAt, "quiet hours")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to reschedule outbox event")

	badStore := outbox.NewPGStore(mockOp, outbox.WithTableName("bad;table"))
	err = badStore.(outbox.Rescheduler).Reschedule(ctx, id, nextAt, "quiet")
	assert.ErrorIs(t, err, outbox.ErrInvalidTableName)
}
