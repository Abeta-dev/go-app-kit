package outbox

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
)

// MemoryStoreOption configures an in-memory outbox MemoryStore.
type MemoryStoreOption func(*MemoryStore)

// WithMemoryLeaseDuration sets the lease duration granted by MemoryStore.FetchPendingBatch (default: 60s).
func WithMemoryLeaseDuration(d time.Duration) MemoryStoreOption {
	return func(s *MemoryStore) {
		if d > 0 {
			s.leaseDuration = d
		}
	}
}

// WithMemoryClock sets a deterministic clock source for MemoryStore timestamps and lease expiry checks.
// When driving a MemoryStore with Relay under a custom or fake clock, pass the same clock function via RelayConfig.Now.
func WithMemoryClock(nowFn func() time.Time) MemoryStoreOption {
	return func(s *MemoryStore) {
		if nowFn != nil {
			s.now = nowFn
		}
	}
}

// MemoryStore is a thread-safe, driver-agnostic in-memory implementation of
// RelayStore, Enqueuer, and Rescheduler supporting DedupeKey coalescing and lease fencing.
type MemoryStore struct {
	mu            sync.Mutex
	events        []Event
	leaseDuration time.Duration
	now           func() time.Time
}

var (
	_ RelayStore            = (*MemoryStore)(nil)
	_ Enqueuer              = (*MemoryStore)(nil)
	_ Rescheduler           = (*MemoryStore)(nil)
	_ LeaseDurationProvider = (*MemoryStore)(nil)
)

// NewMemoryStore constructs an initialized MemoryStore.
func NewMemoryStore(opts ...MemoryStoreOption) *MemoryStore {
	s := &MemoryStore{
		leaseDuration: 60 * time.Second,
		now:           time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// LeaseDuration returns the configured lease duration granted by FetchPendingBatch.
func (s *MemoryStore) LeaseDuration() time.Duration {
	return s.leaseDuration
}

func cloneOutboxEvent(e Event) Event {
	cp := e
	if e.Payload != nil {
		cp.Payload = append([]byte(nil), e.Payload...)
	}
	if e.LockedUntil != nil {
		t := *e.LockedUntil
		cp.LockedUntil = &t
	}
	if e.LeaseToken != nil {
		tok := *e.LeaseToken
		cp.LeaseToken = &tok
	}
	if e.PublishedAt != nil {
		t := *e.PublishedAt
		cp.PublishedAt = &t
	}
	return cp
}

// Enqueue inserts an outbox event into memory. When event.DedupeKey is non-empty and
// an existing StatusPending event shares the same DedupeKey, it coalesces in place
// (updating payload, type, aggregate metadata, and schedule) rather than creating a duplicate.
func (s *MemoryStore) Enqueue(ctx context.Context, event Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	event = NormalizeEvent(event, s.now())

	cp := cloneOutboxEvent(event)

	s.mu.Lock()
	defer s.mu.Unlock()

	if cp.DedupeKey != "" && cp.Status == StatusPending {
		for i := range s.events {
			if s.events[i].Status != StatusPending || s.events[i].DedupeKey != cp.DedupeKey {
				continue
			}
			s.events[i].AggregateType = cp.AggregateType
			s.events[i].AggregateID = cp.AggregateID
			s.events[i].EventType = cp.EventType
			s.events[i].Payload = cp.Payload
			s.events[i].RetryCount = 0
			s.events[i].LastError = ""
			s.events[i].MaxRetries = cp.MaxRetries
			s.events[i].ScheduledAt = cp.ScheduledAt
			s.events[i].NextRetryAt = cp.NextRetryAt
			return nil
		}
	}

	s.events = append(s.events, cp)
	return nil
}

// FetchPendingBatch atomically leases up to limit due events in CreatedAt ascending order.
func (s *MemoryStore) FetchPendingBatch(ctx context.Context, limit int) ([]Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	eligible := make([]int, 0, len(s.events))
	for i := range s.events {
		e := &s.events[i]
		if e.NextRetryAt.After(now) {
			continue
		}
		isPending := e.Status == StatusPending
		isExpiredProcessing := e.Status == StatusProcessing && (e.LockedUntil == nil || !e.LockedUntil.After(now))
		if isPending || isExpiredProcessing {
			eligible = append(eligible, i)
		}
	}

	slices.SortStableFunc(eligible, func(a, b int) int {
		return s.events[a].CreatedAt.Compare(s.events[b].CreatedAt)
	})
	if len(eligible) > limit {
		eligible = eligible[:limit]
	}

	batch := make([]Event, 0, len(eligible))
	for _, idx := range eligible {
		e := &s.events[idx]
		leaseExpiry := now.Add(s.leaseDuration)
		leaseTok := uuid.New()
		e.Status = StatusProcessing
		e.LockedUntil = &leaseExpiry
		e.LeaseToken = &leaseTok
		batch = append(batch, cloneOutboxEvent(*e))
	}
	return batch, nil
}

func (s *MemoryStore) findFencedEventLocked(id uuid.UUID, leaseToken []uuid.UUID) (*Event, error) {
	for i := range s.events {
		e := &s.events[i]
		if e.ID != id {
			continue
		}
		if len(leaseToken) > 0 && leaseToken[0] != uuid.Nil {
			if e.LeaseToken == nil || *e.LeaseToken != leaseToken[0] {
				return nil, ErrLeaseExpired
			}
		}
		return e, nil
	}
	return nil, ErrLeaseExpired
}

// MarkPublished marks the event as StatusPublished when lease fencing matches.
func (s *MemoryStore) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	e, err := s.findFencedEventLocked(id, leaseToken)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	e.Status = StatusPublished
	e.PublishedAt = &now
	e.LockedUntil = nil
	e.LeaseToken = nil
	e.LastError = ""
	return nil
}

// MarkFailed increments RetryCount and reschedules to nextRetry or transitions to StatusDeadLetter.
func (s *MemoryStore) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	e, err := s.findFencedEventLocked(id, leaseToken)
	if err != nil {
		return err
	}
	e.RetryCount++
	e.LastError = lastErr
	e.ScheduledAt = nextRetry.UTC()
	e.NextRetryAt = nextRetry.UTC()
	e.LockedUntil = nil
	e.LeaseToken = nil
	if finalFail {
		e.Status = StatusDeadLetter
	} else {
		e.Status = StatusPending
	}
	return nil
}

// Reschedule returns a leased event to StatusPending at nextAttemptAt without incrementing RetryCount.
func (s *MemoryStore) Reschedule(ctx context.Context, id uuid.UUID, nextAttemptAt time.Time, reason string, leaseToken ...uuid.UUID) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	e, err := s.findFencedEventLocked(id, leaseToken)
	if err != nil {
		return err
	}
	e.Status = StatusPending
	e.LastError = reason
	e.ScheduledAt = nextAttemptAt.UTC()
	e.NextRetryAt = nextAttemptAt.UTC()
	e.LockedUntil = nil
	e.LeaseToken = nil
	return nil
}

// Events returns defensive snapshots of all events stored in memory.
func (s *MemoryStore) Events() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]Event, len(s.events))
	for i := range s.events {
		out[i] = cloneOutboxEvent(s.events[i])
	}
	return out
}
