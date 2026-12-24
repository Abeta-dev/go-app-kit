package outbox_test

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/outbox"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRelay_ProcessBatch_PanickingPublisher(t *testing.T) {
	ctx := context.Background()
	store := newMockStore()

	evt, err := outbox.NewEvent("Order", "ORD-123", "OrderCreated", map[string]string{"user": "alice"})
	require.NoError(t, err)
	err = store.Enqueue(ctx, *evt)
	require.NoError(t, err)

	panickingPublisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		panic("nil pointer dereference in kafka producer")
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     store,
		Publisher:      panickingPublisher,
		BatchSize:      10,
		PollInterval:   50 * time.Millisecond,
		PublishTimeout: 2 * time.Second,
		LeaseDuration:  10 * time.Second,
	})
	require.NoError(t, err)

	// ProcessBatch must not panic and must capture publisher panic as error
	count, err := relay.ProcessBatch(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, count, "event should be counted as processed despite publisher panic")

	// Verify the event was marked as failed in the store
	store.mu.Lock()
	failedInfo, ok := store.failedEvents[evt.ID]
	store.mu.Unlock()

	require.True(t, ok, "event must be marked as failed in store")
	assert.Contains(t, failedInfo.err, "publisher panic: nil pointer dereference in kafka producer")
}

type stallTestStore struct {
	*mockStore
	mu              sync.Mutex
	failForEventID  uuid.UUID
	markFailedCalls []uuid.UUID
}

func (s *stallTestStore) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markFailedCalls = append(s.markFailedCalls, id)
	if id == s.failForEventID {
		return errors.New("db error: failed to record failure state")
	}
	return s.mockStore.MarkFailed(ctx, id, lastErr, nextRetry, finalFail, leaseToken...)
}

func TestRelay_ProcessBatch_MarkFailedError_DoesNotStallBatch(t *testing.T) {
	ctx := context.Background()
	baseStore := newMockStore()

	evt1, err := outbox.NewEvent("Order", "ORD-1", "OrderCreated", map[string]string{"id": "1"})
	require.NoError(t, err)
	evt2, err := outbox.NewEvent("Order", "ORD-2", "OrderCreated", map[string]string{"id": "2"})
	require.NoError(t, err)

	require.NoError(t, baseStore.Enqueue(ctx, *evt1))
	require.NoError(t, baseStore.Enqueue(ctx, *evt2))

	store := &stallTestStore{
		mockStore:      baseStore,
		failForEventID: evt1.ID,
	}

	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		if event.ID == evt1.ID {
			return errors.New("network transient error")
		}
		return nil
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     store,
		Publisher:      publisher,
		BatchSize:      10,
		PollInterval:   50 * time.Millisecond,
		PublishTimeout: 2 * time.Second,
		LeaseDuration:  10 * time.Second,
	})
	require.NoError(t, err)

	// Processing batch must not abort on evt1 MarkFailed error, and must continue to evt2
	count, err := relay.ProcessBatch(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "db error: failed to record failure state")
	assert.Equal(t, 1, count, "evt2 was published successfully, evt1 skipped after MarkFailed error")

	// Verify evt2 was published
	baseStore.mu.Lock()
	assert.Contains(t, baseStore.publishedIDs, evt2.ID)
	baseStore.mu.Unlock()

	// Verify MarkFailed was attempted on evt1
	store.mu.Lock()
	assert.Contains(t, store.markFailedCalls, evt1.ID)
	store.mu.Unlock()
}

type markPubFailOnceStore struct {
	*mockStore
	failID uuid.UUID
}

func (s *markPubFailOnceStore) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	if id == s.failID {
		return errors.New("mark published transient error")
	}
	return s.mockStore.MarkPublished(ctx, id, leaseToken...)
}

func TestRelay_ProcessBatch_MarkPublishedError_ContinuesBatch_AndSurvivesCancel(t *testing.T) {
	ctx := context.Background()
	baseStore := newMockStore()

	evt1, err := outbox.NewEvent("Order", "ORD-PUB-1", "OrderCreated", map[string]string{"id": "1"})
	require.NoError(t, err)
	evt2, err := outbox.NewEvent("Order", "ORD-PUB-2", "OrderCreated", map[string]string{"id": "2"})
	require.NoError(t, err)
	require.NoError(t, baseStore.Enqueue(ctx, *evt1))
	require.NoError(t, baseStore.Enqueue(ctx, *evt2))

	store := &markPubFailOnceStore{mockStore: baseStore, failID: evt1.ID}
	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     store,
		Publisher:      outbox.PublisherFunc(func(context.Context, outbox.Event) error { return nil }),
		BatchSize:      10,
		PublishTimeout: 2 * time.Second,
		LeaseDuration:  10 * time.Second,
	})
	require.NoError(t, err)

	count, err := relay.ProcessBatch(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mark published transient error")
	assert.Equal(t, 1, count, "evt2 must still be processed after evt1 MarkPublished fails")

	baseStore.mu.Lock()
	assert.Contains(t, baseStore.publishedIDs, evt2.ID)
	baseStore.mu.Unlock()

	// Graceful shutdown: ctx canceled immediately during Publish still persists MarkPublished via WithoutCancel
	memStore := outbox.NewMemoryStore()
	eShutdown, err := outbox.NewEvent("Order", "ORD-SHUT", "OrderCreated", map[string]string{"s": "1"})
	require.NoError(t, err)
	require.NoError(t, memStore.Enqueue(ctx, *eShutdown))

	cancelCtx, cancel := context.WithCancel(ctx)
	shutdownRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: memStore,
		Publisher: outbox.PublisherFunc(func(context.Context, outbox.Event) error {
			cancel()
			return nil
		}),
	})
	require.NoError(t, err)

	processed, err := shutdownRelay.ProcessBatch(cancelCtx)
	require.NoError(t, err)
	assert.Equal(t, 1, processed)
	stored := memStore.Events()
	require.Len(t, stored, 1)
	assert.Equal(t, outbox.StatusPublished, stored[0].Status, "MarkPublished must survive parent ctx cancellation")
}

type panickingStore struct {
	*mockStore
	panicOnFetch bool
	panicOnce    atomic.Bool
	fetchCount   atomic.Int32
}

func (p *panickingStore) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	p.fetchCount.Add(1)
	if p.panicOnFetch || p.panicOnce.Swap(false) {
		panic("unexpected database driver panic")
	}
	return p.mockStore.FetchPendingBatch(ctx, limit)
}

func TestRelay_RunWorker_RecoversFromPanic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	store := &panickingStore{
		mockStore:    newMockStore(),
		panicOnFetch: true,
	}

	dummyPublisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		return nil
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     store,
		Publisher:      dummyPublisher,
		BatchSize:      5,
		PollInterval:   20 * time.Millisecond,
		PublishTimeout: 1 * time.Second,
		LeaseDuration:  5 * time.Second,
		Concurrency:    2,
	})
	require.NoError(t, err)

	// Start relay - worker goroutine will panic on FetchPendingBatch,
	// but the per-tick defer-recover ensures the process/test does not crash.
	err = relay.Start(ctx)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.GreaterOrEqual(t, store.fetchCount.Load(), int32(4), "workers must survive panicking ticks and keep polling")
}

func TestRelay_RunWorker_TransientPanicDoesNotKillWorker(t *testing.T) {
	base := newMockStore()
	evt, err := outbox.NewEvent("Order", "ORD-SURVIVE", "OrderCreated", map[string]string{"ok": "1"})
	require.NoError(t, err)
	require.NoError(t, base.Enqueue(context.Background(), *evt))

	store := &panickingStore{mockStore: base}
	store.panicOnce.Store(true)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	var published atomic.Int32
	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:   store,
		PollInterval: 15 * time.Millisecond,
		Concurrency:  1,
		Publisher: outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
			published.Add(1)
			cancel()
			return nil
		}),
	})
	require.NoError(t, err)

	_ = relay.Start(ctx)
	assert.Equal(t, int32(1), published.Load(), "single worker must survive transient FetchPendingBatch panic and publish on next tick")
}

func TestRelay_PublishContextCappedByLeaseDeadline(t *testing.T) {
	evt, err := outbox.NewEvent("Order", "ORD-LEASE-CAP", "OrderCreated", map[string]string{"k": "v"})
	require.NoError(t, err)
	shortExpiry := time.Now().Add(80 * time.Millisecond)
	evt.LockedUntil = &shortExpiry

	store := &nilLeaseStore{events: []outbox.Event{*evt}}
	var observedDeadline time.Time
	var hasDeadline bool

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     store,
		PublishTimeout: 5 * time.Second,
		LeaseDuration:  60 * time.Second,
		Publisher: outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
			observedDeadline, hasDeadline = ctx.Deadline()
			return nil
		}),
	})
	require.NoError(t, err)

	count, err := relay.ProcessBatch(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	require.True(t, hasDeadline)
	assert.False(t, observedDeadline.After(shortExpiry), "pubCtx deadline %v must be capped at LockedUntil %v", observedDeadline, shortExpiry)
}

func TestBackoffWithJitter_HighAttemptsAndMaxInt64Overflow(t *testing.T) {
	base := 100 * time.Millisecond
	max := 5 * time.Second

	for _, attempt := range []int{31, 40, 63, 100} {
		d := outbox.BackoffWithJitter(attempt, base, max)
		assert.GreaterOrEqual(t, d, time.Duration(0))
		assert.LessOrEqual(t, d, max)
	}

	// Trigger multiplier > math.MaxInt64/int64(baseDelay) and ceiling == math.MaxInt64 (with maxDelay = 0)
	dOverflow := outbox.BackoffWithJitter(30, 10*time.Second, 0)
	assert.GreaterOrEqual(t, dOverflow, time.Duration(0))
}

type nilLeaseStore struct {
	events       []outbox.Event
	publishedIDs []uuid.UUID
	failedIDs    []uuid.UUID
}

func (n *nilLeaseStore) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	return n.events, nil
}

func (n *nilLeaseStore) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	n.publishedIDs = append(n.publishedIDs, id)
	return nil
}

func (n *nilLeaseStore) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	n.failedIDs = append(n.failedIDs, id)
	return nil
}

func TestRelay_ProcessBatch_NilLeaseToken(t *testing.T) {
	evt1, _ := outbox.NewEvent("Order", "ORD-NIL-1", "Created", map[string]string{"a": "1"})
	evt1.LeaseToken = nil
	evt2, _ := outbox.NewEvent("Order", "ORD-NIL-2", "Created", map[string]string{"a": "2"})
	evt2.LeaseToken = nil

	store := &nilLeaseStore{events: []outbox.Event{*evt1, *evt2}}
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		if event.ID == evt2.ID {
			return errors.New("publish error on nil lease event")
		}
		return nil
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: store,
		Publisher:  publisher,
	})
	require.NoError(t, err)

	count, err := relay.ProcessBatch(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, count)
	assert.Equal(t, []uuid.UUID{evt1.ID}, store.publishedIDs)
	assert.Equal(t, []uuid.UUID{evt2.ID}, store.failedIDs)

	// Also verify context cancellation mid-batch between events
	batchCtx, batchCancel := context.WithCancel(context.Background())
	midCancelPublisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		batchCancel()
		return nil
	})
	relayCancel, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: &nilLeaseStore{events: []outbox.Event{*evt1, *evt2}},
		Publisher:  midCancelPublisher,
	})
	require.NoError(t, err)
	partialCount, err := relayCancel.ProcessBatch(batchCtx)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, partialCount)
}

type cancelOnDrainStore struct {
	cancel context.CancelFunc
	calls  int
}

func (c *cancelOnDrainStore) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	c.calls++
	evts := make([]outbox.Event, limit)
	for i := 0; i < limit; i++ {
		evts[i] = outbox.Event{ID: uuid.New(), EventType: "DrainCancel"}
	}
	return evts, nil
}

func (c *cancelOnDrainStore) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	c.cancel()
	return nil
}

func (c *cancelOnDrainStore) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	return nil
}

func TestRelay_RunWorker_DrainContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store := &cancelOnDrainStore{cancel: cancel}
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		return nil
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		BatchSize:    1,
		PollInterval: 5 * time.Millisecond,
		RelayStore:   store,
		Publisher:    publisher,
	})
	require.NoError(t, err)

	err = relay.Start(ctx)
	assert.ErrorIs(t, err, context.Canceled)
}

type failingRescheduleStore struct {
	events        []outbox.Event
	rescheduled   []uuid.UUID
	rescheduleErr error
	markFailedHit bool
}

func (s *failingRescheduleStore) FetchPendingBatch(context.Context, int) ([]outbox.Event, error) {
	return s.events, nil
}
func (s *failingRescheduleStore) MarkPublished(context.Context, uuid.UUID, ...uuid.UUID) error {
	return nil
}
func (s *failingRescheduleStore) MarkFailed(context.Context, uuid.UUID, string, time.Time, bool, ...uuid.UUID) error {
	s.markFailedHit = true
	return nil
}
func (s *failingRescheduleStore) Reschedule(_ context.Context, id uuid.UUID, _ time.Time, _ string, _ ...uuid.UUID) error {
	s.rescheduled = append(s.rescheduled, id)
	return s.rescheduleErr
}

func TestRelay_GracefulShutdownDoesNotDeadLetter_AndStoreLeaseValidation(t *testing.T) {
	ctx := context.Background()

	// 1. Graceful shutdown context.Canceled must reschedule without incrementing RetryCount or dead-lettering (even with MaxRetries=1!)
	memStore := outbox.NewMemoryStore(outbox.WithMemoryLeaseDuration(30 * time.Second))
	assert.Equal(t, 30*time.Second, memStore.LeaseDuration())

	evt, err := outbox.NewEvent("Order", "ORD-SHUT-1", "OrderPaid", map[string]string{"id": "1"}, 1)
	require.NoError(t, err)
	require.NoError(t, memStore.Enqueue(ctx, *evt))

	shutCtx, shutCancel := context.WithCancel(ctx)
	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     memStore,
		PublishTimeout: 5 * time.Second,
		Publisher: outbox.PublisherFunc(func(pubCtx context.Context, e outbox.Event) error {
			shutCancel()
			<-pubCtx.Done()
			return pubCtx.Err()
		}),
	})
	require.NoError(t, err)

	processed, err := relay.ProcessBatch(shutCtx)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 0, processed)

	events := memStore.Events()
	require.Len(t, events, 1)
	assert.Equal(t, outbox.StatusPending, events[0].Status, "graceful shutdown must return event to PENDING, never DEAD_LETTER")
	assert.Equal(t, 0, events[0].RetryCount, "graceful shutdown must not increment retry_count")
	assert.Nil(t, events[0].LeaseToken, "lease must be released cleanly for immediate pickup")

	// 2. Shutdown cancel when store implements Rescheduler with nil LeaseToken and Reschedule error
	evNilTok, _ := outbox.NewEvent("Order", "ORD-SHUT-2", "OrderPaid", map[string]string{"id": "2"}, 1)
	evNilTok.LeaseToken = nil
	reschBoom := errors.New("reschedule db error")
	frs := &failingRescheduleStore{events: []outbox.Event{*evNilTok}, rescheduleErr: reschBoom}
	shutCtx2, shutCancel2 := context.WithCancel(ctx)
	relay2, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: frs,
		Publisher: outbox.PublisherFunc(func(pubCtx context.Context, _ outbox.Event) error {
			shutCancel2()
			return pubCtx.Err()
		}),
	})
	require.NoError(t, err)
	_, err = relay2.ProcessBatch(shutCtx2)
	assert.ErrorIs(t, err, context.Canceled)
	assert.ErrorIs(t, err, reschBoom)
	assert.False(t, frs.markFailedHit, "shutdown cancel must never invoke MarkFailed")

	// 3. Shutdown cancel when store does NOT implement Rescheduler -> must NOT call MarkFailed (avoids dead-lettering)
	evPlain, _ := outbox.NewEvent("Order", "ORD-SHUT-3", "OrderPaid", map[string]string{"id": "3"}, 1)
	ns := &nilLeaseStore{events: []outbox.Event{*evPlain}}
	shutCtx3, shutCancel3 := context.WithCancel(ctx)
	relay3, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: ns,
		Publisher: outbox.PublisherFunc(func(pubCtx context.Context, _ outbox.Event) error {
			shutCancel3()
			return pubCtx.Err()
		}),
	})
	require.NoError(t, err)
	_, err = relay3.ProcessBatch(shutCtx3)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, ns.failedIDs, "non-Rescheduler store must not call MarkFailed on parent shutdown cancel")

	// 4. Contrast: per-event PublishTimeout (parent ctx still alive) MUST call MarkFailed and increment retry_count!
	timeoutStore := outbox.NewMemoryStore(outbox.WithMemoryLeaseDuration(30 * time.Second))
	evTO, _ := outbox.NewEvent("Order", "ORD-TO-1", "OrderPaid", map[string]string{"id": "to"}, 3)
	require.NoError(t, timeoutStore.Enqueue(ctx, *evTO))
	toRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     timeoutStore,
		PublishTimeout: 25 * time.Millisecond,
		Publisher: outbox.PublisherFunc(func(pubCtx context.Context, _ outbox.Event) error {
			<-pubCtx.Done()
			return pubCtx.Err()
		}),
	})
	require.NoError(t, err)
	toProcessed, err := toRelay.ProcessBatch(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, toProcessed)
	toEvents := timeoutStore.Events()
	assert.Equal(t, 1, toEvents[0].RetryCount, "per-event PublishTimeout must still increment RetryCount")

	// 5. LeaseDurationProvider validation in NewRelay rejects store.LeaseDuration() <= PublishTimeout or < 5s
	shortLeaseStore := outbox.NewMemoryStore(outbox.WithMemoryLeaseDuration(5 * time.Second))
	_, err = outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     shortLeaseStore,
		PublishTimeout: 5 * time.Second,
		Publisher:      outbox.PublisherFunc(func(context.Context, outbox.Event) error { return nil }),
	})
	assert.ErrorIs(t, err, outbox.ErrInvalidLeaseDuration, "store lease == publish timeout must fail closed")

	subMinStore := outbox.NewMemoryStore(outbox.WithMemoryLeaseDuration(3 * time.Second))
	_, err = outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     subMinStore,
		PublishTimeout: 1 * time.Second,
		Publisher:      outbox.PublisherFunc(func(context.Context, outbox.Event) error { return nil }),
	})
	assert.ErrorIs(t, err, outbox.ErrInvalidLeaseDuration, "store lease < 5s must fail closed")

	// Zero/negative LeaseDurationProvider must also fail closed instead of silently skipping validation.
	zeroLeaseStore := &customLeaseStore{RelayStore: outbox.NewMemoryStore(), lease: 0}
	_, err = outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     zeroLeaseStore,
		PublishTimeout: 1 * time.Second,
		Publisher:      outbox.PublisherFunc(func(context.Context, outbox.Event) error { return nil }),
	})
	assert.ErrorIs(t, err, outbox.ErrInvalidLeaseDuration, "store lease == 0 must fail closed")

	// 6. Multi-event batch shutdown MUST release ALL remaining leased events immediately (even when publisher returns a non-wrapped error!).
	multiStore := outbox.NewMemoryStore(outbox.WithMemoryLeaseDuration(30 * time.Second))
	for i := range 3 {
		ev, evErr := outbox.NewEvent("Order", "ORD-MULTI-"+string(rune('1'+i)), "OrderPaid", map[string]int{"i": i}, 1)
		require.NoError(t, evErr)
		require.NoError(t, multiStore.Enqueue(ctx, *ev))
	}
	multiCtx, multiCancel := context.WithCancel(ctx)
	multiRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: multiStore,
		BatchSize:  10,
		Publisher: outbox.PublisherFunc(func(_ context.Context, _ outbox.Event) error {
			multiCancel()
			return errors.New("grpc: rpc canceled without wrapping context.Canceled")
		}),
	})
	require.NoError(t, err)
	processedMulti, err := multiRelay.ProcessBatch(multiCtx)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 0, processedMulti)
	for _, ev := range multiStore.Events() {
		assert.Equal(t, outbox.StatusPending, ev.Status, "all leased batch events must return to PENDING on shutdown")
		assert.Equal(t, 0, ev.RetryCount, "shutdown must not increment RetryCount on any event")
		assert.Nil(t, ev.LeaseToken, "lease token must be cleared on every remaining event")
	}

	// 7. Top-of-loop shutdown cancel after Event 0 MarkPublished failure preserves batchErr AND releases Event 1.
	e0, _ := outbox.NewEvent("Order", "ORD-TOP-0", "OrderPaid", map[string]string{"i": "0"}, 2)
	e1, _ := outbox.NewEvent("Order", "ORD-TOP-1", "OrderPaid", map[string]string{"i": "1"}, 2)
	markPubBoom := errors.New("mark published transient err")
	topStore := &batchShutdownStore{
		events:         []outbox.Event{*e0, *e1},
		markPubErrFor:  e0.ID,
		markPublishErr: markPubBoom,
	}
	topCtx, topCancel := context.WithCancel(ctx)
	topRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: topStore,
		Publisher: outbox.PublisherFunc(func(_ context.Context, ev outbox.Event) error {
			if ev.ID == e0.ID {
				topCancel()
			}
			return nil
		}),
	})
	require.NoError(t, err)
	_, err = topRelay.ProcessBatch(topCtx)
	assert.ErrorIs(t, err, context.Canceled)
	assert.ErrorIs(t, err, markPubBoom, "top-of-loop shutdown cancel must preserve earlier batchErr")
	assert.Equal(t, []uuid.UUID{e1.ID}, topStore.rescheduled, "unprocessed trailing events must be released on top-of-loop cancel")

	// 8. Poison-pill (MarkNonRetryable) and DeferUntil errors still follow their explicit semantics even if ctx cancels.
	deferStore := outbox.NewMemoryStore(outbox.WithMemoryLeaseDuration(30 * time.Second))
	evDef, _ := outbox.NewEvent("Order", "ORD-DEF-SHUT", "OrderPaid", map[string]string{"k": "v"}, 2)
	require.NoError(t, deferStore.Enqueue(ctx, *evDef))
	defCtx, defCancel := context.WithCancel(ctx)
	deferUntil := time.Now().UTC().Add(10 * time.Minute)
	defRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: deferStore,
		Publisher: outbox.PublisherFunc(func(_ context.Context, _ outbox.Event) error {
			defCancel()
			return outbox.DeferUntil(deferUntil, "quiet hours")
		}),
	})
	require.NoError(t, err)
	defCount, err := defRelay.ProcessBatch(defCtx)
	require.NoError(t, err)
	assert.Equal(t, 1, defCount)
	assert.Equal(t, "quiet hours", deferStore.Events()[0].LastError)

	poisonStore := outbox.NewMemoryStore(outbox.WithMemoryLeaseDuration(30 * time.Second))
	evPoison, _ := outbox.NewEvent("Order", "ORD-POISON-SHUT", "OrderPaid", map[string]string{"k": "v"}, 5)
	require.NoError(t, poisonStore.Enqueue(ctx, *evPoison))
	poisonCtx, poisonCancel := context.WithCancel(ctx)
	poisonRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: poisonStore,
		Publisher: outbox.PublisherFunc(func(_ context.Context, _ outbox.Event) error {
			poisonCancel()
			return outbox.MarkNonRetryable(errors.New("schema invalid"))
		}),
	})
	require.NoError(t, err)
	poisonCount, err := poisonRelay.ProcessBatch(poisonCtx)
	require.NoError(t, err)
	assert.Equal(t, 1, poisonCount)
	assert.Equal(t, outbox.StatusDeadLetter, poisonStore.Events()[0].Status)
}

type customLeaseStore struct {
	outbox.RelayStore
	lease time.Duration
}

func (s *customLeaseStore) LeaseDuration() time.Duration {
	return s.lease
}

type batchShutdownStore struct {
	events         []outbox.Event
	markPubErrFor  uuid.UUID
	markPublishErr error
	rescheduled    []uuid.UUID
}

func (s *batchShutdownStore) FetchPendingBatch(context.Context, int) ([]outbox.Event, error) {
	return s.events, nil
}
func (s *batchShutdownStore) MarkPublished(_ context.Context, id uuid.UUID, _ ...uuid.UUID) error {
	if id == s.markPubErrFor {
		return s.markPublishErr
	}
	return nil
}
func (s *batchShutdownStore) MarkFailed(context.Context, uuid.UUID, string, time.Time, bool, ...uuid.UUID) error {
	return nil
}
func (s *batchShutdownStore) Reschedule(_ context.Context, id uuid.UUID, _ time.Time, _ string, _ ...uuid.UUID) error {
	s.rescheduled = append(s.rescheduled, id)
	return nil
}

func TestRelay_BackoffFunc_CustomScheduleNegativeClampingAndNilDefault(t *testing.T) {
	ctx := context.Background()

	// 1. Custom fixed retry schedule [5m, 15m, 60m] receives 0-based RetryCount on each failure
	schedule := []time.Duration{5 * time.Minute, 15 * time.Minute, 60 * time.Minute}
	var observedAttempts []int

	store := newMockStore()
	evt, err := outbox.NewEvent("Notification", "NTF-1", "EmailRequested", map[string]string{"id": "1"}, 5)
	require.NoError(t, err)
	require.NoError(t, store.Enqueue(ctx, *evt))

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: store,
		Publisher: outbox.PublisherFunc(func(context.Context, outbox.Event) error {
			return errors.New("provider 503")
		}),
		BackoffFunc: func(attempt int) time.Duration {
			observedAttempts = append(observedAttempts, attempt)
			return schedule[min(attempt, len(schedule)-1)]
		},
	})
	require.NoError(t, err)

	for i, wantDelay := range schedule {
		before := time.Now().UTC()
		count, procErr := relay.ProcessBatch(ctx)
		after := time.Now().UTC()
		require.NoError(t, procErr)
		assert.Equal(t, 1, count)

		store.mu.Lock()
		failed := store.failedEvents[evt.ID]
		store.mu.Unlock()

		assert.False(t, failed.finalFail, "attempt %d must remain retryable", i)
		assert.False(t, failed.nextRetry.Before(before.Add(wantDelay)), "attempt %d nextRetry %v must be >= %v", i, failed.nextRetry, before.Add(wantDelay))
		assert.False(t, failed.nextRetry.After(after.Add(wantDelay)), "attempt %d nextRetry %v must be <= %v", i, failed.nextRetry, after.Add(wantDelay))
	}
	assert.Equal(t, []int{0, 1, 2}, observedAttempts)

	// 2. Negative and zero BackoffFunc return values clamp to 0; negative RetryCount clamps attempt to 0
	negStore := newMockStore()
	negEvt, err := outbox.NewEvent("Notification", "NTF-2", "EmailRequested", map[string]string{"id": "2"}, 5)
	require.NoError(t, err)
	negEvt.RetryCount = -2
	require.NoError(t, negStore.Enqueue(ctx, *negEvt))

	var clampedAttempt int
	negRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: negStore,
		Publisher: outbox.PublisherFunc(func(context.Context, outbox.Event) error {
			return errors.New("transient error")
		}),
		BackoffFunc: func(attempt int) time.Duration {
			clampedAttempt = attempt
			return -30 * time.Second
		},
	})
	require.NoError(t, err)

	beforeNeg := time.Now().UTC()
	count, err := negRelay.ProcessBatch(ctx)
	afterNeg := time.Now().UTC()
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	assert.Equal(t, 0, clampedAttempt, "negative RetryCount must clamp to attempt 0")

	negStore.mu.Lock()
	negFailed := negStore.failedEvents[negEvt.ID]
	negStore.mu.Unlock()
	assert.False(t, negFailed.nextRetry.Before(beforeNeg), "negative backoff must clamp to 0, not schedule in the past")
	assert.False(t, negFailed.nextRetry.After(afterNeg.Add(time.Second)), "clamped 0 backoff must schedule immediately")

	// 3. Nil BackoffFunc preserves default BackoffWithJitter behavior
	defStore := newMockStore()
	defEvt, err := outbox.NewEvent("Notification", "NTF-3", "EmailRequested", map[string]string{"id": "3"}, 5)
	require.NoError(t, err)
	require.NoError(t, defStore.Enqueue(ctx, *defEvt))

	defRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:  defStore,
		BackoffBase: 50 * time.Millisecond,
		BackoffMax:  200 * time.Millisecond,
		Publisher: outbox.PublisherFunc(func(context.Context, outbox.Event) error {
			return errors.New("transient default error")
		}),
	})
	require.NoError(t, err)

	beforeDef := time.Now().UTC()
	count, err = defRelay.ProcessBatch(ctx)
	afterDef := time.Now().UTC()
	require.NoError(t, err)
	assert.Equal(t, 1, count)

	defStore.mu.Lock()
	defFailed := defStore.failedEvents[defEvt.ID]
	defStore.mu.Unlock()
	assert.False(t, defFailed.nextRetry.Before(beforeDef))
	assert.False(t, defFailed.nextRetry.After(afterDef.Add(200*time.Millisecond)))

	// 4. Panicking BackoffFunc recovers cleanly and falls back to BackoffWithJitter
	panicStore := newMockStore()
	panicEvt, err := outbox.NewEvent("Notification", "NTF-4", "EmailRequested", map[string]string{"id": "4"}, 5)
	require.NoError(t, err)
	require.NoError(t, panicStore.Enqueue(ctx, *panicEvt))

	panicRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:  panicStore,
		BackoffBase: 50 * time.Millisecond,
		BackoffMax:  200 * time.Millisecond,
		Publisher: outbox.PublisherFunc(func(context.Context, outbox.Event) error {
			return errors.New("transient panic test error")
		}),
		BackoffFunc: func(int) time.Duration {
			panic("slice index out of range")
		},
	})
	require.NoError(t, err)
	beforePanic := time.Now().UTC()
	count, err = panicRelay.ProcessBatch(ctx)
	afterPanic := time.Now().UTC()
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	panicStore.mu.Lock()
	panicFailed := panicStore.failedEvents[panicEvt.ID]
	panicStore.mu.Unlock()
	assert.False(t, panicFailed.finalFail)
	assert.False(t, panicFailed.nextRetry.Before(beforePanic))
	assert.False(t, panicFailed.nextRetry.After(afterPanic.Add(200*time.Millisecond)))

	// 5. Extreme BackoffFunc overflow (math.MaxInt64) clamps to 30-day safety ceiling
	maxStore := newMockStore()
	maxEvt, err := outbox.NewEvent("Notification", "NTF-5", "EmailRequested", map[string]string{"id": "5"}, 5)
	require.NoError(t, err)
	require.NoError(t, maxStore.Enqueue(ctx, *maxEvt))

	maxRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: maxStore,
		Publisher: outbox.PublisherFunc(func(context.Context, outbox.Event) error {
			return errors.New("transient overflow test error")
		}),
		BackoffFunc: func(int) time.Duration {
			return time.Duration(math.MaxInt64)
		},
	})
	require.NoError(t, err)
	beforeMax := time.Now().UTC()
	count, err = maxRelay.ProcessBatch(ctx)
	afterMax := time.Now().UTC()
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	maxStore.mu.Lock()
	maxFailed := maxStore.failedEvents[maxEvt.ID]
	maxStore.mu.Unlock()
	const wantCap = 30 * 24 * time.Hour
	assert.False(t, maxFailed.nextRetry.Before(beforeMax.Add(wantCap)))
	assert.False(t, maxFailed.nextRetry.After(afterMax.Add(wantCap)))

	// 6. Terminal dead-letter failures (poison pill / max retries exhausted) skip calling BackoffFunc
	termStore := newMockStore()
	termEvt, err := outbox.NewEvent("Notification", "NTF-6", "EmailRequested", map[string]string{"id": "6"}, 1)
	require.NoError(t, err)
	require.NoError(t, termStore.Enqueue(ctx, *termEvt))

	calledOnTerminal := false
	termRelay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: termStore,
		Publisher: outbox.PublisherFunc(func(context.Context, outbox.Event) error {
			return errors.New("terminal failure")
		}),
		BackoffFunc: func(int) time.Duration {
			calledOnTerminal = true
			return time.Minute
		},
	})
	require.NoError(t, err)
	count, err = termRelay.ProcessBatch(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	assert.False(t, calledOnTerminal, "BackoffFunc must not be invoked on terminal dead-letter failures")
}

func TestRelay_InjectedClock_DeterministicPastClock(t *testing.T) {
	ctx := context.Background()

	type fakeClock struct {
		mu  sync.Mutex
		now time.Time
	}
	newClock := func(start time.Time) *fakeClock {
		return &fakeClock{now: start}
	}
	nowFn := func(c *fakeClock) func() time.Time {
		return func() time.Time {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.now
		}
	}
	advance := func(c *fakeClock, d time.Duration) time.Time {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.now = c.now.Add(d)
		return c.now
	}

	t.Run("publishes with shared past fake clock and bounds PublishTimeout relatively", func(t *testing.T) {
		baseTime := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		clk := newClock(baseTime)
		clock := nowFn(clk)

		store := outbox.NewMemoryStore(
			outbox.WithMemoryLeaseDuration(30*time.Second),
			outbox.WithMemoryClock(clock),
		)

		evt := outbox.Event{
			AggregateType: "Order",
			AggregateID:   "ORD-CLK-1",
			EventType:     "OrderCreated",
			Payload:       []byte(`{"ok":true}`),
			MaxRetries:    3,
		}
		require.NoError(t, store.Enqueue(ctx, evt))

		var observedRemaining time.Duration
		var observedCtxErr error
		relay, err := outbox.NewRelay(outbox.RelayConfig{
			RelayStore:     store,
			PublishTimeout: 2 * time.Second,
			Now:            clock,
			Publisher: outbox.PublisherFunc(func(pubCtx context.Context, _ outbox.Event) error {
				observedCtxErr = pubCtx.Err()
				deadline, ok := pubCtx.Deadline()
				require.True(t, ok, "publish context must have a deadline")
				observedRemaining = time.Until(deadline)
				return nil
			}),
		})
		require.NoError(t, err)

		count, err := relay.ProcessBatch(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, count, "event leased under past fake clock must publish instead of skipping as expired")
		assert.NoError(t, observedCtxErr, "publish context must not expire immediately when injected clock is in the past")
		assert.Greater(t, observedRemaining, 500*time.Millisecond, "relative publish timeout should remain near 2s")
		assert.LessOrEqual(t, observedRemaining, 2100*time.Millisecond)

		stored := store.Events()
		require.Len(t, stored, 1)
		assert.Equal(t, outbox.StatusPublished, stored[0].Status)
		require.NotNil(t, stored[0].PublishedAt)
		assert.True(t, stored[0].PublishedAt.Equal(baseTime))
	})

	t.Run("caps publish context by remaining lease duration and handles nil LockedUntil with injected clock", func(t *testing.T) {
		baseTime := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		clk := newClock(baseTime)
		clock := nowFn(clk)

		shortExpiry := baseTime.Add(90 * time.Millisecond)
		evShort := outbox.Event{
			ID:          uuid.New(),
			EventType:   "ShortLease",
			LockedUntil: &shortExpiry,
			MaxRetries:  3,
		}
		evNoLease := outbox.Event{
			ID:          uuid.New(),
			EventType:   "NoLease",
			LockedUntil: nil,
			MaxRetries:  3,
		}

		store := &nilLeaseStore{events: []outbox.Event{evShort, evNoLease}}
		observed := make(map[uuid.UUID]time.Duration, 2)
		relay, err := outbox.NewRelay(outbox.RelayConfig{
			RelayStore:     store,
			PublishTimeout: 4 * time.Second,
			LeaseDuration:  30 * time.Second,
			Now:            clock,
			Publisher: outbox.PublisherFunc(func(pubCtx context.Context, e outbox.Event) error {
				deadline, ok := pubCtx.Deadline()
				require.True(t, ok)
				observed[e.ID] = time.Until(deadline)
				return nil
			}),
		})
		require.NoError(t, err)

		count, err := relay.ProcessBatch(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, count)
		assert.Greater(t, observed[evShort.ID], time.Duration(0))
		assert.LessOrEqual(t, observed[evShort.ID], 250*time.Millisecond, "remaining lease (90ms) must cap PublishTimeout (4s)")
		assert.Greater(t, observed[evNoLease.ID], 2*time.Second, "nil LockedUntil must retain full PublishTimeout")
		assert.LessOrEqual(t, observed[evNoLease.ID], 4100*time.Millisecond)
	})

	t.Run("computes nextRetry and zero-until deferral from injected clock normalized to UTC", func(t *testing.T) {
		ist := time.FixedZone("IST", 5*3600+30*60)
		baseLocal := time.Date(2020, 1, 1, 5, 30, 0, 0, ist) // 2020-01-01T00:00:00Z
		clk := newClock(baseLocal)
		clock := nowFn(clk)

		store := outbox.NewMemoryStore(
			outbox.WithMemoryLeaseDuration(30*time.Second),
			outbox.WithMemoryClock(clock),
		)

		failEvt := outbox.Event{
			AggregateType: "Order",
			AggregateID:   "ORD-FAIL",
			EventType:     "OrderCreated",
			Payload:       []byte(`{"kind":"fail"}`),
			MaxRetries:    5,
		}
		deferEvt := outbox.Event{
			AggregateType: "Order",
			AggregateID:   "ORD-DEFER",
			EventType:     "OrderCreated",
			Payload:       []byte(`{"kind":"defer"}`),
			MaxRetries:    5,
		}
		require.NoError(t, store.Enqueue(ctx, failEvt))
		require.NoError(t, store.Enqueue(ctx, deferEvt))

		relay, err := outbox.NewRelay(outbox.RelayConfig{
			RelayStore:  store,
			BackoffBase: 10 * time.Second,
			BackoffMax:  1 * time.Minute,
			BackoffFunc: func(int) time.Duration { return 45 * time.Second },
			Now:         clock,
			Publisher: outbox.PublisherFunc(func(_ context.Context, e outbox.Event) error {
				if e.AggregateID == "ORD-FAIL" {
					// Advance clock during publish to verify failure timestamp reads post-publish clock.
					advance(clk, 2*time.Second)
					return errors.New("broker unavailable")
				}
				return outbox.DeferUntil(time.Time{}, "rate limit")
			}),
		})
		require.NoError(t, err)

		count, err := relay.ProcessBatch(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, count)

		wantFailRetry := time.Date(2020, 1, 1, 0, 0, 47, 0, time.UTC) // 00:00:02Z + 45s
		wantDeferAt := time.Date(2020, 1, 1, 0, 0, 12, 0, time.UTC)   // 00:00:02Z + 10s BackoffBase
		events := store.Events()
		require.Len(t, events, 2)
		for _, ev := range events {
			assert.Equal(t, outbox.StatusPending, ev.Status)
			assert.Equal(t, time.UTC, ev.NextRetryAt.Location())
			switch ev.AggregateID {
			case "ORD-FAIL":
				assert.Equal(t, 1, ev.RetryCount)
				assert.True(t, ev.NextRetryAt.Equal(wantFailRetry), "got %v, want %v", ev.NextRetryAt, wantFailRetry)
			case "ORD-DEFER":
				assert.Equal(t, 0, ev.RetryCount)
				assert.Equal(t, "rate limit", ev.LastError)
				assert.True(t, ev.NextRetryAt.Equal(wantDeferAt), "got %v, want %v", ev.NextRetryAt, wantDeferAt)
			}
		}

		// Advancing clock to 00:00:11Z leaves both events not yet due; at 00:00:12Z only ORD-DEFER is due.
		advance(clk, 9*time.Second) // 00:00:11Z
		batch, err := store.FetchPendingBatch(ctx, 10)
		require.NoError(t, err)
		assert.Empty(t, batch)

		advance(clk, 1*time.Second) // 00:00:12Z
		batch, err = store.FetchPendingBatch(ctx, 10)
		require.NoError(t, err)
		require.Len(t, batch, 1)
		assert.Equal(t, "ORD-DEFER", batch[0].AggregateID)
	})

	t.Run("skips event when injected clock reaches or passes LockedUntil", func(t *testing.T) {
		baseTime := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		clk := newClock(baseTime)
		clock := nowFn(clk)

		expiry := baseTime.Add(30 * time.Second)
		ev := outbox.Event{
			ID:          uuid.New(),
			EventType:   "LeaseCheck",
			LockedUntil: &expiry,
			MaxRetries:  3,
		}
		store := &nilLeaseStore{events: []outbox.Event{ev}}

		var published atomic.Int32
		relay, err := outbox.NewRelay(outbox.RelayConfig{
			RelayStore: store,
			Now:        clock,
			Publisher: outbox.PublisherFunc(func(context.Context, outbox.Event) error {
				published.Add(1)
				return nil
			}),
		})
		require.NoError(t, err)

		// Exact boundary (now == LockedUntil): lease is expired (!LockedUntil.After(now)).
		advance(clk, 30*time.Second)
		count, err := relay.ProcessBatch(ctx)
		require.NoError(t, err)
		assert.Equal(t, 0, count)
		assert.Equal(t, int32(0), published.Load())

		// Strictly past LockedUntil: still skipped.
		advance(clk, 5*time.Second)
		count, err = relay.ProcessBatch(ctx)
		require.NoError(t, err)
		assert.Equal(t, 0, count)
		assert.Equal(t, int32(0), published.Load())
	})

	t.Run("releaseEventsOnShutdown uses injected clock so events remain immediately eligible", func(t *testing.T) {
		baseTime := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		clk := newClock(baseTime)
		clock := nowFn(clk)

		store := outbox.NewMemoryStore(
			outbox.WithMemoryLeaseDuration(30*time.Second),
			outbox.WithMemoryClock(clock),
		)
		for i := range 2 {
			require.NoError(t, store.Enqueue(ctx, outbox.Event{
				AggregateType: "Order",
				AggregateID:   "ORD-SHUT-CLK-" + string(rune('1'+i)),
				EventType:     "OrderPaid",
				Payload:       []byte(`{"ok":true}`),
				MaxRetries:    1,
			}))
		}

		shutCtx, shutCancel := context.WithCancel(ctx)
		shutRelay, err := outbox.NewRelay(outbox.RelayConfig{
			RelayStore: store,
			Now:        clock,
			Publisher: outbox.PublisherFunc(func(pubCtx context.Context, _ outbox.Event) error {
				shutCancel()
				<-pubCtx.Done()
				return pubCtx.Err()
			}),
		})
		require.NoError(t, err)

		processed, err := shutRelay.ProcessBatch(shutCtx)
		assert.ErrorIs(t, err, context.Canceled)
		assert.Equal(t, 0, processed)

		for _, ev := range store.Events() {
			assert.Equal(t, outbox.StatusPending, ev.Status)
			assert.Equal(t, 0, ev.RetryCount)
			assert.Nil(t, ev.LeaseToken)
			assert.True(t, ev.NextRetryAt.Equal(baseTime), "shutdown release NextRetryAt=%v must match injected clock %v", ev.NextRetryAt, baseTime)
		}

		// Subsequent relay at the exact same fake clock immediately picks up and publishes both released events.
		recoveryRelay, err := outbox.NewRelay(outbox.RelayConfig{
			RelayStore: store,
			Now:        clock,
			Publisher: outbox.PublisherFunc(func(context.Context, outbox.Event) error {
				return nil
			}),
		})
		require.NoError(t, err)

		recovered, err := recoveryRelay.ProcessBatch(ctx)
		require.NoError(t, err)
		assert.Equal(t, 2, recovered)
		for _, ev := range store.Events() {
			assert.Equal(t, outbox.StatusPublished, ev.Status)
		}
	})

	t.Run("concurrent workers with thread-safe injected clock under race detector", func(t *testing.T) {
		baseTime := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		clk := newClock(baseTime)
		clock := nowFn(clk)

		store := outbox.NewMemoryStore(
			outbox.WithMemoryLeaseDuration(30*time.Second),
			outbox.WithMemoryClock(clock),
		)

		const total = 12
		for i := range total {
			require.NoError(t, store.Enqueue(ctx, outbox.Event{
				AggregateType: "Order",
				AggregateID:   "ORD-RACE-" + string(rune('A'+i)),
				EventType:     "OrderCreated",
				Payload:       []byte(`{"n":1}`),
				MaxRetries:    3,
			}))
		}

		runCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()

		var published atomic.Int32
		relay, err := outbox.NewRelay(outbox.RelayConfig{
			RelayStore:   store,
			BatchSize:    4,
			PollInterval: 5 * time.Millisecond,
			Concurrency:  4,
			Now:          clock,
			Publisher: outbox.PublisherFunc(func(context.Context, outbox.Event) error {
				if published.Add(1) == total {
					cancel()
				}
				return nil
			}),
		})
		require.NoError(t, err)

		err = relay.Start(runCtx)
		assert.ErrorIs(t, err, context.Canceled)
		assert.Equal(t, int32(total), published.Load())
		for _, ev := range store.Events() {
			assert.Equal(t, outbox.StatusPublished, ev.Status)
		}
	})
}
