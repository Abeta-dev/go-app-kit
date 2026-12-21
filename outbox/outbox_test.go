package outbox_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/outbox"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

type mockStore struct {
	mu           sync.Mutex
	events       []outbox.Event
	publishedIDs []uuid.UUID
	failedEvents map[uuid.UUID]struct {
		err       string
		nextRetry time.Time
		finalFail bool
	}
	lockedEvents map[uuid.UUID]bool
	fetchErr     error
	markPubErr   error
	markFailErr  error
}

func newMockStore() *mockStore {
	return &mockStore{
		failedEvents: make(map[uuid.UUID]struct {
			err       string
			nextRetry time.Time
			finalFail bool
		}),
		lockedEvents: make(map[uuid.UUID]bool),
	}
}

func (m *mockStore) Enqueue(ctx context.Context, event outbox.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
	return nil
}

func (m *mockStore) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fetchErr != nil {
		return nil, m.fetchErr
	}

	var batch []outbox.Event
	now := time.Now().UTC()
	for i := range m.events {
		if len(batch) >= limit {
			break
		}
		e := &m.events[i]
		if e.Status == outbox.StatusPublished || e.Status == outbox.StatusDeadLetter {
			continue
		}

		isPending := e.Status == outbox.StatusPending
		isExpiredProcessing := e.Status == outbox.StatusProcessing && (e.LockedUntil == nil || e.LockedUntil.Before(now))
		if (isPending || isExpiredProcessing) && !m.lockedEvents[e.ID] {
			m.lockedEvents[e.ID] = true
			leaseExpiry := now.Add(60 * time.Second)
			leaseTok := uuid.New()
			e.Status = outbox.StatusProcessing
			e.LockedUntil = &leaseExpiry
			e.LeaseToken = &leaseTok
			batch = append(batch, *e)
		}
	}
	return batch, nil
}

func (m *mockStore) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.markPubErr != nil {
		return m.markPubErr
	}
	delete(m.lockedEvents, id) // Release lock upon transaction commit
	m.publishedIDs = append(m.publishedIDs, id)
	for i, e := range m.events {
		if e.ID == id {
			if len(leaseToken) > 0 && leaseToken[0] != uuid.Nil {
				if e.LeaseToken == nil || *e.LeaseToken != leaseToken[0] {
					return outbox.ErrLeaseExpired
				}
			}
			now := time.Now().UTC()
			m.events[i].Status = outbox.StatusPublished
			m.events[i].PublishedAt = &now
		}
	}
	return nil
}

func (m *mockStore) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.markFailErr != nil {
		return m.markFailErr
	}
	delete(m.lockedEvents, id) // Release lock upon failure recording
	m.failedEvents[id] = struct {
		err       string
		nextRetry time.Time
		finalFail bool
	}{
		err:       lastErr,
		nextRetry: nextRetry,
		finalFail: finalFail,
	}

	for i, e := range m.events {
		if e.ID == id {
			if len(leaseToken) > 0 && leaseToken[0] != uuid.Nil {
				if e.LeaseToken == nil || *e.LeaseToken != leaseToken[0] {
					return outbox.ErrLeaseExpired
				}
			}
			m.events[i].RetryCount++
			m.events[i].LastError = lastErr
			m.events[i].ScheduledAt = nextRetry
			m.events[i].NextRetryAt = nextRetry
			m.events[i].LockedUntil = nil
			m.events[i].LeaseToken = nil
			if finalFail {
				m.events[i].Status = outbox.StatusDeadLetter
			} else {
				m.events[i].Status = outbox.StatusPending
			}
		}
	}
	return nil
}

func TestEvent_NewAndUnmarshal(t *testing.T) {
	type OrderPayload struct {
		OrderID string  `json:"order_id"`
		Amount  float64 `json:"amount"`
	}

	payload := OrderPayload{OrderID: "ORD-123", Amount: 499.99}
	evt, err := outbox.NewEvent("Order", "ORD-123", "OrderCreated", payload, 3)
	if err != nil {
		t.Fatalf("NewEvent failed: %v", err)
	}

	if evt.ID == uuid.Nil {
		t.Fatalf("expected non-nil UUID")
	}
	if evt.Status != outbox.StatusPending {
		t.Fatalf("expected PENDING status, got %s", evt.Status)
	}
	if evt.MaxRetries != 3 {
		t.Fatalf("expected max retries 3, got %d", evt.MaxRetries)
	}

	var parsed OrderPayload
	if err := evt.UnmarshalPayload(&parsed); err != nil {
		t.Fatalf("UnmarshalPayload failed: %v", err)
	}
	if parsed.OrderID != "ORD-123" || parsed.Amount != 499.99 {
		t.Fatalf("unexpected unmarshaled data: %+v", parsed)
	}
}

func TestRelay_ProcessBatch_Success(t *testing.T) {
	store := newMockStore()
	evt1, _ := outbox.NewEvent("Invoice", "INV-1", "InvoiceCreated", map[string]string{"inv": "1"})
	evt2, _ := outbox.NewEvent("Invoice", "INV-2", "InvoiceCreated", map[string]string{"inv": "2"})
	_ = store.Enqueue(context.Background(), *evt1)
	_ = store.Enqueue(context.Background(), *evt2)

	var publishedEvents []outbox.Event
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		publishedEvents = append(publishedEvents, event)
		return nil
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: store,
		Publisher:  publisher,
		BatchSize:  10,
	})
	if err != nil {
		t.Fatalf("NewRelay failed: %v", err)
	}

	count, err := relay.ProcessBatch(context.Background())
	if err != nil {
		t.Fatalf("ProcessBatch failed: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 processed events, got %d", count)
	}
	if len(publishedEvents) != 2 {
		t.Fatalf("expected 2 published events, got %d", len(publishedEvents))
	}
	if len(store.publishedIDs) != 2 {
		t.Fatalf("expected 2 marked published, got %d", len(store.publishedIDs))
	}
}

func TestRelay_ProcessBatch_RetryAndDeadLetter(t *testing.T) {
	store := newMockStore()
	// Event with 1 max retry so it fails permanently on 1st error
	evtFail, _ := outbox.NewEvent("Payment", "PAY-1", "PaymentFailed", map[string]string{"pay": "1"}, 1)
	// Event with 5 max retries so it enters retry backoff
	evtRetry, _ := outbox.NewEvent("Payment", "PAY-2", "PaymentPending", map[string]string{"pay": "2"}, 5)
	_ = store.Enqueue(context.Background(), *evtFail)
	_ = store.Enqueue(context.Background(), *evtRetry)

	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		return errors.New("upstream service unavailable")
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:   store,
		Publisher:    publisher,
		BackoffBase:  100 * time.Millisecond,
		PollInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRelay failed: %v", err)
	}

	count, err := relay.ProcessBatch(context.Background())
	if err != nil {
		t.Fatalf("ProcessBatch failed: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 processed, got %d", count)
	}

	failInfo := store.failedEvents[evtFail.ID]
	if !failInfo.finalFail {
		t.Fatalf("expected evtFail to be marked finalFail: %+v", failInfo)
	}
	if store.events[0].Status != outbox.StatusDeadLetter {
		t.Fatalf("expected evtFail status to be %s, got %s", outbox.StatusDeadLetter, store.events[0].Status)
	}

	retryInfo := store.failedEvents[evtRetry.ID]
	if retryInfo.finalFail {
		t.Fatalf("expected evtRetry NOT to be marked finalFail: %+v", retryInfo)
	}
	if store.events[1].Status != outbox.StatusPending {
		t.Fatalf("expected evtRetry status to remain %s, got %s", outbox.StatusPending, store.events[1].Status)
	}
}

func TestRelay_StartAndShutdown(t *testing.T) {
	store := newMockStore()
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		return nil
	})

	relay, _ := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:   store,
		Publisher:    publisher,
		PollInterval: 10 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	err := relay.Start(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}

func TestRelay_ValidationErrors(t *testing.T) {
	_, err := outbox.NewRelay(outbox.RelayConfig{})
	if !errors.Is(err, outbox.ErrMissingStore) {
		t.Fatalf("expected ErrMissingStore, got %v", err)
	}

	_, err = outbox.NewRelay(outbox.RelayConfig{
		RelayStore: newMockStore(),
	})
	if !errors.Is(err, outbox.ErrMissingPublisher) {
		t.Fatalf("expected ErrMissingPublisher, got %v", err)
	}
}

func TestBackoffWithJitter_BoundsAndRandomization(t *testing.T) {
	baseDelay := 50 * time.Millisecond
	maxDelay := 1 * time.Second

	// 1. Verify bounds across multiple retry attempts
	for attempt := 0; attempt <= 10; attempt++ {
		multiplier := int64(1) << attempt
		expectedCeiling := baseDelay * time.Duration(multiplier)
		if expectedCeiling > maxDelay {
			expectedCeiling = maxDelay
		}

		for sample := 0; sample < 20; sample++ {
			d := outbox.BackoffWithJitter(attempt, baseDelay, maxDelay)
			if d < 0 {
				t.Fatalf("attempt %d: negative delay %v", attempt, d)
			}
			if d > expectedCeiling {
				t.Fatalf("attempt %d: delay %v exceeded ceiling %v", attempt, d, expectedCeiling)
			}
		}
	}

	// 2. Verify randomization (jitter variance) to prevent thundering herd
	const samples = 100
	delays := make(map[time.Duration]bool)
	var minVal, maxVal time.Duration = maxDelay, 0

	for i := 0; i < samples; i++ {
		d := outbox.BackoffWithJitter(3, 100*time.Millisecond, 2*time.Second)
		delays[d] = true
		if d < minVal {
			minVal = d
		}
		if d > maxVal {
			maxVal = d
		}
	}

	// With 100 samples and 800ms ceiling, we expect high entropy (many distinct values)
	if len(delays) < 10 {
		t.Fatalf("expected randomized jitter across samples, got only %d distinct values", len(delays))
	}
	if minVal == maxVal {
		t.Fatalf("expected distinct min and max jitter values, got min=%v max=%v", minVal, maxVal)
	}

	// 3. Edge cases
	if d := outbox.BackoffWithJitter(-5, baseDelay, maxDelay); d < 0 || d > baseDelay {
		t.Fatalf("expected attempt < 0 to clamp to attempt 0, got %v", d)
	}
	if d := outbox.BackoffWithJitter(0, 0, maxDelay); d != 0 {
		t.Fatalf("expected baseDelay <= 0 to return 0, got %v", d)
	}
	if d := outbox.BackoffWithJitter(0, -10*time.Millisecond, maxDelay); d != 0 {
		t.Fatalf("expected negative baseDelay to return 0, got %v", d)
	}
	if d := outbox.BackoffWithJitter(5, 5*time.Second, 500*time.Millisecond); d > 500*time.Millisecond {
		t.Fatalf("expected cap when maxDelay < baseDelay, got %v", d)
	}
	// Very large attempt should not panic or overflow
	if d := outbox.BackoffWithJitter(100, baseDelay, maxDelay); d < 0 || d > maxDelay {
		t.Fatalf("expected large attempt to not overflow, got %v", d)
	}
	// Zero maxDelay (uncapped)
	if d := outbox.BackoffWithJitter(2, 10*time.Millisecond, 0); d < 0 || d > 40*time.Millisecond {
		t.Fatalf("expected uncapped delay to be within 40ms, got %v", d)
	}
}

func TestRelay_DeadLetter_MaxRetries(t *testing.T) {
	store := newMockStore()
	evt, err := outbox.NewEvent("Account", "ACC-100", "AccountSuspended", map[string]string{"reason": "fraud"}, 2)
	if err != nil {
		t.Fatalf("NewEvent failed: %v", err)
	}
	_ = store.Enqueue(context.Background(), *evt)

	publishCount := 0
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		publishCount++
		return errors.New("transient network timeout")
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:   store,
		Publisher:    publisher,
		BackoffBase:  10 * time.Millisecond,
		PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRelay failed: %v", err)
	}

	// Attempt 1: retry_count becomes 1 (< max_retries 2) -> remains PENDING
	count, err := relay.ProcessBatch(context.Background())
	if err != nil {
		t.Fatalf("ProcessBatch failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 event processed, got %d", count)
	}
	if store.events[0].Status != outbox.StatusPending {
		t.Fatalf("expected status PENDING after 1 failure, got %s", store.events[0].Status)
	}
	if store.events[0].RetryCount != 1 {
		t.Fatalf("expected retry_count 1, got %d", store.events[0].RetryCount)
	}
	if store.failedEvents[evt.ID].finalFail {
		t.Fatalf("expected finalFail to be false on attempt 1")
	}

	// Attempt 2: retry_count becomes 2 (>= max_retries 2) -> transitions to StatusDeadLetter
	store.events[0].NextRetryAt = time.Now().UTC().Add(-time.Second)
	count, err = relay.ProcessBatch(context.Background())
	if err != nil {
		t.Fatalf("ProcessBatch failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 event processed, got %d", count)
	}
	if store.events[0].Status != outbox.StatusDeadLetter {
		t.Fatalf("expected status %s after exhausting max retries, got %s", outbox.StatusDeadLetter, store.events[0].Status)
	}
	if !store.events[0].IsDeadLetter() {
		t.Fatalf("expected IsDeadLetter() to be true")
	}
	if store.events[0].RetryCount != 2 {
		t.Fatalf("expected retry_count 2, got %d", store.events[0].RetryCount)
	}
	if !store.failedEvents[evt.ID].finalFail {
		t.Fatalf("expected finalFail to be true after exceeding max retries")
	}

	// Attempt 3: FetchPendingBatch should now skip the dead_letter event
	batch, err := store.FetchPendingBatch(context.Background(), 10)
	if err != nil {
		t.Fatalf("FetchPendingBatch failed: %v", err)
	}
	if len(batch) != 0 {
		t.Fatalf("expected 0 pending events after dead_lettering, got %d", len(batch))
	}
}

func TestRelay_DeadLetter_PoisonPill(t *testing.T) {
	store := newMockStore()
	// Event configured with 10 max retries — should NOT wait for 10 attempts
	evt, err := outbox.NewEvent("Order", "ORD-999", "OrderPlaced", map[string]string{"bad": "data"}, 10)
	if err != nil {
		t.Fatalf("NewEvent failed: %v", err)
	}
	_ = store.Enqueue(context.Background(), *evt)

	publishCalls := 0
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		publishCalls++
		return outbox.ErrPoisonPill
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: store,
		Publisher:  publisher,
	})
	if err != nil {
		t.Fatalf("NewRelay failed: %v", err)
	}

	count, err := relay.ProcessBatch(context.Background())
	if err != nil {
		t.Fatalf("ProcessBatch failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 processed event, got %d", count)
	}
	if publishCalls != 1 {
		t.Fatalf("expected exactly 1 publish attempt, got %d", publishCalls)
	}

	// Verify immediate transition to StatusDeadLetter on attempt 1
	if store.events[0].Status != outbox.StatusDeadLetter {
		t.Fatalf("expected poison pill event to immediately enter %s, got %s", outbox.StatusDeadLetter, store.events[0].Status)
	}
	if !store.events[0].IsDeadLetter() {
		t.Fatalf("expected IsDeadLetter() to be true")
	}
	if !store.failedEvents[evt.ID].finalFail {
		t.Fatalf("expected finalFail to be true for poison pill")
	}
}

func TestRelay_DeadLetter_WrappedNonRetryable(t *testing.T) {
	store := newMockStore()
	evt, _ := outbox.NewEvent("Customer", "CUST-1", "CustomerCreated", map[string]string{"id": "1"}, 5)
	_ = store.Enqueue(context.Background(), *evt)

	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		return outbox.MarkNonRetryable(errors.New("schema validation failed: missing required customer_id"))
	})

	relay, _ := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: store,
		Publisher:  publisher,
	})

	count, err := relay.ProcessBatch(context.Background())
	if err != nil {
		t.Fatalf("ProcessBatch failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 processed event, got %d", count)
	}

	if store.events[0].Status != outbox.StatusDeadLetter {
		t.Fatalf("expected wrapped non-retryable event to transition to %s, got %s", outbox.StatusDeadLetter, store.events[0].Status)
	}
	if !store.failedEvents[evt.ID].finalFail {
		t.Fatalf("expected finalFail to be true")
	}
}

func TestRelay_DeadLetter_MalformedJSON(t *testing.T) {
	store := newMockStore()
	// Manually construct event with corrupted payload bytes
	evt := &outbox.Event{
		ID:            uuid.New(),
		AggregateType: "Telemetry",
		AggregateID:   "TEL-404",
		EventType:     "MetricRecorded",
		Payload:       []byte("{bad-json-payload-corrupted"),
		Status:        outbox.StatusPending,
		RetryCount:    0,
		MaxRetries:    5,
		ScheduledAt:   time.Now().UTC(),
		CreatedAt:     time.Now().UTC(),
	}
	_ = store.Enqueue(context.Background(), *evt)

	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		var target map[string]any
		if err := event.UnmarshalPayload(&target); err != nil {
			return outbox.MarkNonRetryable(err)
		}
		return nil
	})

	relay, _ := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: store,
		Publisher:  publisher,
	})

	count, err := relay.ProcessBatch(context.Background())
	if err != nil {
		t.Fatalf("ProcessBatch failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 processed event, got %d", count)
	}

	if store.events[0].Status != outbox.StatusDeadLetter {
		t.Fatalf("expected malformed JSON event to transition to %s, got %s", outbox.StatusDeadLetter, store.events[0].Status)
	}
	if !store.failedEvents[evt.ID].finalFail {
		t.Fatalf("expected finalFail to be true for malformed payload")
	}
}

func TestIsNonRetryable_Contract(t *testing.T) {
	// 1. nil error
	if outbox.IsNonRetryable(nil) {
		t.Errorf("expected IsNonRetryable(nil) to be false")
	}

	// 2. ErrNonRetryable
	if !outbox.IsNonRetryable(outbox.ErrNonRetryable) {
		t.Errorf("expected IsNonRetryable(ErrNonRetryable) to be true")
	}

	// 3. Wrapped ErrNonRetryable
	wrappedSentinel := fmt.Errorf("transport failed: %w", outbox.ErrNonRetryable)
	if !outbox.IsNonRetryable(wrappedSentinel) {
		t.Errorf("expected IsNonRetryable(wrappedSentinel) to be true")
	}

	// 4. ErrPoisonPill
	if !outbox.IsNonRetryable(outbox.ErrPoisonPill) {
		t.Errorf("expected IsNonRetryable(ErrPoisonPill) to be true")
	}

	// 5. MarkNonRetryable
	customErr := errors.New("invalid payload structure")
	marked := outbox.MarkNonRetryable(customErr)
	if !outbox.IsNonRetryable(marked) {
		t.Errorf("expected IsNonRetryable(MarkNonRetryable) to be true")
	}

	// 6. Wrapped MarkNonRetryable
	wrappedMarked := fmt.Errorf("caller wrap: %w", marked)
	if !outbox.IsNonRetryable(wrappedMarked) {
		t.Errorf("expected IsNonRetryable(wrappedMarked) to be true")
	}

	// 7. Standard transient error
	transientErr := errors.New("dial tcp: connection reset by peer")
	if outbox.IsNonRetryable(transientErr) {
		t.Errorf("expected transient error to be retryable (false)")
	}

	// 8. MarkNonRetryable(nil) returns nil
	if outbox.MarkNonRetryable(nil) != nil {
		t.Errorf("expected MarkNonRetryable(nil) to return nil")
	}

	// 9. NonRetryableError with nil Err has default message
	nilNre := &outbox.NonRetryableError{}
	if nilNre.Error() != "non-retryable error" {
		t.Errorf("expected 'non-retryable error', got %q", nilNre.Error())
	}

	// 10. NonRetryableError Unwrap
	customWrap := errors.New("underlying root")
	nreWithErr := &outbox.NonRetryableError{Err: customWrap}
	if !errors.Is(nreWithErr.Unwrap(), customWrap) {
		t.Errorf("expected Unwrap() to return underlying error")
	}

	// 11. NonRetryable method returns true
	if !nilNre.NonRetryable() {
		t.Errorf("expected NonRetryable() to return true")
	}
}

func TestEvent_StatusHelpers(t *testing.T) {
	evt, _ := outbox.NewEvent("Order", "123", "Created", map[string]string{"k": "v"})
	if evt.IsDeadLetter() {
		t.Fatalf("new event should not be dead letter")
	}
	if evt.Status.IsTerminal() {
		t.Fatalf("new event status should not be terminal")
	}

	evt.MarkDeadLetter("corrupted schema")
	if !evt.IsDeadLetter() {
		t.Fatalf("expected IsDeadLetter() to be true")
	}
	if evt.Status != outbox.StatusDeadLetter {
		t.Fatalf("expected StatusDeadLetter, got %s", evt.Status)
	}
	if !evt.Status.IsTerminal() {
		t.Fatalf("expected IsTerminal() to be true")
	}
	if evt.LastError != "corrupted schema" {
		t.Fatalf("unexpected LastError: %s", evt.LastError)
	}
}

func TestEvent_NextRetryAt_Initialization(t *testing.T) {
	evt, err := outbox.NewEvent("Payment", "pay-100", "PaymentSettled", map[string]string{"amt": "500"})
	if err != nil {
		t.Fatalf("NewEvent failed: %v", err)
	}
	if evt.NextRetryAt.IsZero() {
		t.Fatalf("expected NextRetryAt to be initialized")
	}
	if evt.ScheduledAt.IsZero() {
		t.Fatalf("expected ScheduledAt to be initialized")
	}
	if !evt.NextRetryAt.Equal(evt.ScheduledAt) {
		t.Fatalf("expected NextRetryAt to equal ScheduledAt on initial creation")
	}
}

func TestRelay_MultiWorkerConcurrency(t *testing.T) {
	store := newMockStore()
	const totalEvents = 80
	for i := 0; i < totalEvents; i++ {
		evt, _ := outbox.NewEvent("Invoice", fmt.Sprintf("INV-%d", i), "InvoiceCreated", map[string]int{"num": i})
		_ = store.Enqueue(context.Background(), *evt)
	}

	var pubMu sync.Mutex
	publishedMap := make(map[uuid.UUID]int)

	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		// Simulate broker network latency
		time.Sleep(1 * time.Millisecond)
		pubMu.Lock()
		publishedMap[event.ID]++
		pubMu.Unlock()
		return nil
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		BatchSize:    10,
		PollInterval: 5 * time.Millisecond,
		Concurrency:  4, // 4 concurrent worker goroutines
		RelayStore:   store,
		Publisher:    publisher,
	})
	if err != nil {
		t.Fatalf("NewRelay failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	relayErrCh := make(chan error, 1)
	go func() {
		relayErrCh <- relay.Start(ctx)
	}()

	// Wait until all events are processed or context times out
	deadline := time.Now().Add(1800 * time.Millisecond)
	for {
		store.mu.Lock()
		pubCount := len(store.publishedIDs)
		store.mu.Unlock()

		if pubCount >= totalEvents {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for concurrent workers: published %d/%d", pubCount, totalEvents)
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	<-relayErrCh

	pubMu.Lock()
	defer pubMu.Unlock()

	if len(publishedMap) != totalEvents {
		t.Fatalf("expected %d distinct events published, got %d", totalEvents, len(publishedMap))
	}

	for id, count := range publishedMap {
		if count != 1 {
			t.Fatalf("event %s published %d times (expected exactly 1 - duplicate detected!)", id, count)
		}
	}
}

func TestRelay_ProcessBatch_MarkPublishedError(t *testing.T) {
	store := newMockStore()
	evt, _ := outbox.NewEvent("Invoice", "INV-ERR-1", "InvoiceCreated", map[string]string{"inv": "1"})
	_ = store.Enqueue(context.Background(), *evt)

	publisherCalled := false
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		publisherCalled = true
		return nil
	})

	expectedErr := errors.New("db connection closed during MarkPublished")
	store.markPubErr = expectedErr

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: store,
		Publisher:  publisher,
	})
	if err != nil {
		t.Fatalf("NewRelay failed: %v", err)
	}

	count, err := relay.ProcessBatch(context.Background())
	if err == nil {
		t.Fatalf("expected error from ProcessBatch when MarkPublished fails, got nil")
	}
	if !errors.Is(err, expectedErr) && !strings.Contains(err.Error(), expectedErr.Error()) {
		t.Fatalf("expected error to contain %v, got %v", expectedErr, err)
	}
	if count != 0 {
		t.Fatalf("expected processedCount to be 0 on MarkPublished failure, got %d", count)
	}
	if !publisherCalled {
		t.Fatalf("expected publisher to have been called")
	}
	if len(store.publishedIDs) != 0 {
		t.Fatalf("event should not be recorded as published")
	}
}

func TestStore_ConcurrentFetchPendingBatch_NoOverlap(t *testing.T) {
	store := newMockStore()
	const totalEvents = 100
	for i := 0; i < totalEvents; i++ {
		evt, _ := outbox.NewEvent("Order", fmt.Sprintf("ORD-%d", i), "OrderCreated", map[string]int{"n": i})
		_ = store.Enqueue(context.Background(), *evt)
	}

	const numWorkers = 10
	var wg sync.WaitGroup
	fetchedIDs := make([][]uuid.UUID, numWorkers)

	startGate := make(chan struct{})
	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func(workerIdx int) {
			defer wg.Done()
			<-startGate // ensure high contention simultaneous start
			batch, err := store.FetchPendingBatch(context.Background(), 10)
			if err != nil {
				t.Errorf("worker %d: FetchPendingBatch failed: %v", workerIdx, err)
				return
			}
			for _, e := range batch {
				fetchedIDs[workerIdx] = append(fetchedIDs[workerIdx], e.ID)
			}
		}(w)
	}

	close(startGate)
	wg.Wait()

	// Verify all returned events are mutually disjoint (no overlapping leases)
	seen := make(map[uuid.UUID]int)
	totalFetched := 0
	for workerIdx, ids := range fetchedIDs {
		for _, id := range ids {
			totalFetched++
			seen[id]++
			if seen[id] > 1 {
				t.Fatalf("event %s was fetched by multiple workers! Worker %d saw duplicate (count=%d)", id, workerIdx, seen[id])
			}
		}
	}

	if totalFetched != totalEvents {
		t.Fatalf("expected all %d events to be fetched across %d workers, got %d", totalEvents, numWorkers, totalFetched)
	}
	if len(seen) != totalEvents {
		t.Fatalf("expected %d unique events, got %d", totalEvents, len(seen))
	}
}

func TestRelay_ProcessBatch_MarkFailedError(t *testing.T) {
	store := newMockStore()
	evt, _ := outbox.NewEvent("Invoice", "INV-FAIL-1", "InvoiceCreated", map[string]string{"k": "v"})
	_ = store.Enqueue(context.Background(), *evt)

	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		return errors.New("network failure")
	})

	expectedErr := errors.New("db disconnect during MarkFailed")
	store.markFailErr = expectedErr

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: store,
		Publisher:  publisher,
	})
	if err != nil {
		t.Fatalf("NewRelay failed: %v", err)
	}

	_, err = relay.ProcessBatch(context.Background())
	if err == nil {
		t.Fatalf("expected error from ProcessBatch when MarkFailed fails, got nil")
	}
	if !strings.Contains(err.Error(), expectedErr.Error()) {
		t.Fatalf("expected error to contain %v, got %v", expectedErr, err)
	}
}

func TestRelayConfig_LeaseDurationValidation(t *testing.T) {
	store := newMockStore()
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error { return nil })

	// Case 1: LeaseDuration < 5s
	_, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:    store,
		Publisher:     publisher,
		LeaseDuration: 4 * time.Second,
	})
	if !errors.Is(err, outbox.ErrInvalidLeaseDuration) {
		t.Fatalf("expected ErrInvalidLeaseDuration for lease duration < 5s, got %v", err)
	}

	// Case 2: LeaseDuration <= PublishTimeout
	_, err = outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     store,
		Publisher:      publisher,
		PublishTimeout: 10 * time.Second,
		LeaseDuration:  10 * time.Second,
	})
	if !errors.Is(err, outbox.ErrInvalidLeaseDuration) {
		t.Fatalf("expected ErrInvalidLeaseDuration for LeaseDuration <= PublishTimeout, got %v", err)
	}

	// Case 3: LeaseDuration < PublishTimeout
	_, err = outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     store,
		Publisher:      publisher,
		PublishTimeout: 15 * time.Second,
		LeaseDuration:  10 * time.Second,
	})
	if !errors.Is(err, outbox.ErrInvalidLeaseDuration) {
		t.Fatalf("expected ErrInvalidLeaseDuration for LeaseDuration < PublishTimeout, got %v", err)
	}

	// Case 4: Valid custom configuration
	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     store,
		Publisher:      publisher,
		PublishTimeout: 2 * time.Second,
		LeaseDuration:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected error for valid config: %v", err)
	}
	if relay == nil {
		t.Fatalf("expected non-nil relay")
	}
}

func TestRelay_ProcessBatch_PublishTimeoutBound(t *testing.T) {
	store := newMockStore()
	evt, _ := outbox.NewEvent("Order", "ORD-TIMEOUT-1", "OrderCreated", map[string]string{"k": "v"})
	_ = store.Enqueue(context.Background(), *evt)

	publishReceivedTimeout := make(chan time.Duration, 1)
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		deadline, ok := ctx.Deadline()
		if ok {
			publishReceivedTimeout <- time.Until(deadline)
		} else {
			publishReceivedTimeout <- 0
		}
		return nil
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:     store,
		Publisher:      publisher,
		PublishTimeout: 2 * time.Second,
		LeaseDuration:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewRelay failed: %v", err)
	}

	count, err := relay.ProcessBatch(context.Background())
	if err != nil {
		t.Fatalf("ProcessBatch failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 processed, got %d", count)
	}

	select {
	case remaining := <-publishReceivedTimeout:
		if remaining <= 0 || remaining > 2100*time.Millisecond {
			t.Fatalf("expected timeout bound around 2s, got %v", remaining)
		}
	default:
		t.Fatalf("expected publish context to have deadline")
	}
}

func TestRelay_ProcessBatch_ExpiredLeaseSkipped(t *testing.T) {
	past := time.Now().UTC().Add(-5 * time.Second)
	evt, _ := outbox.NewEvent("Order", "ORD-EXPIRED-1", "OrderCreated", map[string]string{"k": "v"})
	evt.LockedUntil = &past

	customStore := &mockStoreExpired{
		events: []outbox.Event{*evt},
	}

	publisherCalled := false
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		publisherCalled = true
		return nil
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore: customStore,
		Publisher:  publisher,
	})
	if err != nil {
		t.Fatalf("NewRelay failed: %v", err)
	}

	count, err := relay.ProcessBatch(context.Background())
	if err != nil {
		t.Fatalf("ProcessBatch failed: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 processed due to expired lease, got %d", count)
	}
	if publisherCalled {
		t.Fatalf("publisher should not have been called for expired lease")
	}
}

type mockStoreExpired struct {
	events []outbox.Event
}

func (m *mockStoreExpired) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	return m.events, nil
}
func (m *mockStoreExpired) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	return nil
}
func (m *mockStoreExpired) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	return nil
}

type mockDrainStore struct {
	callCount int
	mu        sync.Mutex
}

func (m *mockDrainStore) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callCount++
	if m.callCount == 1 {
		// First call: returns full batch to trigger drain loop
		evts := make([]outbox.Event, limit)
		for i := 0; i < limit; i++ {
			evts[i] = outbox.Event{ID: uuid.New(), EventType: "DrainEvent"}
		}
		return evts, nil
	}
	// Second call in drain loop: returns error to verify logging and break
	return nil, errors.New("drain fetch error")
}

func (m *mockDrainStore) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	return nil
}

func (m *mockDrainStore) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	return nil
}

func TestRelay_RunWorker_DrainErrorLogged(t *testing.T) {
	drainStore := &mockDrainStore{}
	publisher := outbox.PublisherFunc(func(ctx context.Context, event outbox.Event) error {
		return nil
	})

	relay, err := outbox.NewRelay(outbox.RelayConfig{
		BatchSize:    2,
		PollInterval: 10 * time.Millisecond,
		RelayStore:   drainStore,
		Publisher:    publisher,
	})
	if err != nil {
		t.Fatalf("NewRelay failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_ = relay.Start(ctx)

	drainStore.mu.Lock()
	calls := drainStore.callCount
	drainStore.mu.Unlock()

	if calls < 2 {
		t.Fatalf("expected at least 2 fetch calls (initial + drain), got %d", calls)
	}
}

func TestValidateTableName_And_RelayStoreFallback(t *testing.T) {
	for _, valid := range []string{"outbox_events", "public.outbox_events", "events_2026"} {
		assert.NoError(t, outbox.ValidateTableName(valid))
	}
	for _, bad := range []string{"outbox; DROP TABLE x", "bad-name", "123_tbl", "a.b.c", ""} {
		assert.ErrorIs(t, outbox.ValidateTableName(bad), outbox.ErrInvalidTableName)
	}
	evt, err := outbox.NewEvent("Order", "O-1", "Created", map[string]string{"k": "v"}, 7)
	assert.NoError(t, err)
	assert.Equal(t, 7, evt.MaxRetries)
	_, err = outbox.NewEvent("Order", "O-1", "Created", make(chan int))
	assert.Error(t, err)
	r, err := outbox.NewRelay(outbox.RelayConfig{
		RelayStore:  newMockStore(),
		Publisher:   outbox.PublisherFunc(func(context.Context, outbox.Event) error { return nil }),
		BackoffBase: 10 * time.Second,
		BackoffMax:  1 * time.Second,
	})
	assert.NoError(t, err)
	assert.NotNil(t, r)

	// NormalizeEvent normalizes non-zero non-UTC timestamps to UTC.
	ist := time.FixedZone("IST", 5*3600+30*60)
	localTS := time.Date(2026, 12, 19, 18, 30, 0, 0, ist)
	norm := outbox.NormalizeEvent(outbox.Event{
		CreatedAt:   localTS,
		ScheduledAt: localTS.Add(time.Minute),
		NextRetryAt: localTS.Add(2 * time.Minute),
	}, time.Now())
	assert.Equal(t, time.UTC, norm.CreatedAt.Location())
	assert.Equal(t, time.UTC, norm.ScheduledAt.Location())
	assert.Equal(t, time.UTC, norm.NextRetryAt.Location())
	assert.True(t, norm.CreatedAt.Equal(localTS))
}
