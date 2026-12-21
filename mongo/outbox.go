package mongo

import (
	"context"
	"fmt"
	"time"

	"github.com/abeta-dev/go-app-kit/outbox"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

const (
	// DefaultOutboxCollection is the conventional collection name for outbox events.
	DefaultOutboxCollection = "outbox_events"

	defaultOutboxLease  = 60 * time.Second
	minOutboxLease      = 5 * time.Second
	defaultFetchLimit   = 50
	maxFetchLimit       = 1000
	maxCoalesceAttempts = 5
)

// OutboxStore is a MongoDB-backed outbox.RelayStore, outbox.Enqueuer and
// outbox.Rescheduler. Leasing uses one atomic findOneAndUpdate per event with a
// UUID lease token for fencing, so multiple relay replicas never double-process.
type OutboxStore struct {
	c     collection
	lease time.Duration
	now   func() time.Time
}

var (
	_ outbox.RelayStore  = (*OutboxStore)(nil)
	_ outbox.Enqueuer    = (*OutboxStore)(nil)
	_ outbox.Rescheduler = (*OutboxStore)(nil)
)

// OutboxOption configures an OutboxStore.
type OutboxOption func(*OutboxStore)

// WithOutboxLeaseDuration sets the lease granted per fetched event (default 60s, minimum 5s).
func WithOutboxLeaseDuration(d time.Duration) OutboxOption {
	return func(s *OutboxStore) {
		switch {
		case d >= minOutboxLease:
			s.lease = d
		case d > 0:
			s.lease = minOutboxLease
		}
	}
}

// WithOutboxClock overrides the store clock (deterministic tests).
func WithOutboxClock(now func() time.Time) OutboxOption {
	return func(s *OutboxStore) {
		if now != nil {
			s.now = now
		}
	}
}

// NewOutboxStore builds an OutboxStore over coll.
func NewOutboxStore(coll *mdb.Collection, opts ...OutboxOption) (*OutboxStore, error) {
	c, err := newDriverCollection(coll)
	if err != nil {
		return nil, err
	}
	return newOutboxStore(c, opts...), nil
}

func newOutboxStore(c collection, opts ...OutboxOption) *OutboxStore {
	s := &OutboxStore{c: c, lease: defaultOutboxLease}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// LeaseDuration returns the configured lease duration granted per fetched event.
// It satisfies outbox's optional LeaseDurationProvider capability interface so
// outbox.NewRelay validates that the store's lease strictly exceeds PublishTimeout.
func (s *OutboxStore) LeaseDuration() time.Duration {
	return s.lease
}

func (s *OutboxStore) currentTime() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func outboxIndexSpecs() []indexSpec {
	return []indexSpec{
		{
			Keys:          bson.D{{Key: "status", Value: 1}, {Key: "created_at", Value: 1}, {Key: "next_retry_at", Value: 1}},
			PartialFilter: bson.D{{Key: "status", Value: string(outbox.StatusPending)}},
		},
		{
			Keys:          bson.D{{Key: "status", Value: 1}, {Key: "locked_until", Value: 1}, {Key: "created_at", Value: 1}},
			PartialFilter: bson.D{{Key: "status", Value: string(outbox.StatusProcessing)}},
		},
		{
			Keys:          bson.D{{Key: "status", Value: 1}, {Key: "next_retry_at", Value: 1}},
			PartialFilter: bson.D{{Key: "status", Value: string(outbox.StatusPending)}},
		},
		{
			Keys:   bson.D{{Key: "dedupe_key", Value: 1}},
			Unique: true,
			PartialFilter: bson.D{
				{Key: "status", Value: string(outbox.StatusPending)},
				{Key: "dedupe_key", Value: bson.D{{Key: "$type", Value: "string"}}},
			},
		},
	}
}

// EnsureOutboxIndexes creates ESR-compliant partial polling indexes for PENDING,
// oldest-due lag probing ({status: 1, next_retry_at: 1}), and expired PROCESSING
// events, plus the partial unique index that coalesces PENDING events sharing a DedupeKey.
func EnsureOutboxIndexes(ctx context.Context, coll *mdb.Collection) error {
	return ensureIndexes(ctx, coll, outboxIndexSpecs())
}

type outboxDoc struct {
	ID            string     `bson:"_id"`
	AggregateType string     `bson:"aggregate_type"`
	AggregateID   string     `bson:"aggregate_id"`
	EventType     string     `bson:"event_type"`
	DedupeKey     string     `bson:"dedupe_key,omitempty"`
	Payload       []byte     `bson:"payload"`
	Status        string     `bson:"status"`
	RetryCount    int        `bson:"retry_count"`
	MaxRetries    int        `bson:"max_retries"`
	LastError     string     `bson:"last_error,omitempty"`
	ScheduledAt   time.Time  `bson:"scheduled_at"`
	NextRetryAt   time.Time  `bson:"next_retry_at"`
	LockedUntil   *time.Time `bson:"locked_until,omitempty"`
	LeaseToken    string     `bson:"lease_token,omitempty"`
	PublishedAt   *time.Time `bson:"published_at,omitempty"`
	CreatedAt     time.Time  `bson:"created_at"`
}

func (d outboxDoc) event() (outbox.Event, error) {
	id, err := uuid.Parse(d.ID)
	if err != nil {
		return outbox.Event{}, fmt.Errorf("mongo: invalid outbox id %q: %w", d.ID, err)
	}
	e := outbox.Event{
		ID:            id,
		AggregateType: d.AggregateType,
		AggregateID:   d.AggregateID,
		EventType:     d.EventType,
		DedupeKey:     d.DedupeKey,
		Payload:       d.Payload,
		Status:        outbox.Status(d.Status),
		RetryCount:    d.RetryCount,
		MaxRetries:    d.MaxRetries,
		LastError:     d.LastError,
		ScheduledAt:   d.ScheduledAt.UTC(),
		NextRetryAt:   d.NextRetryAt.UTC(),
		LockedUntil:   d.LockedUntil,
		PublishedAt:   d.PublishedAt,
		CreatedAt:     d.CreatedAt.UTC(),
	}
	if d.LeaseToken != "" {
		tok, err := uuid.Parse(d.LeaseToken)
		if err != nil {
			return outbox.Event{}, fmt.Errorf("mongo: invalid outbox lease token %q: %w", d.LeaseToken, err)
		}
		e.LeaseToken = &tok
	}
	return e, nil
}

// Enqueue persists event. When event.DedupeKey is set and the event is PENDING, an
// existing PENDING event with the same key is coalesced in place (payload, schedule
// and retry state are refreshed) instead of creating a duplicate.
func (s *OutboxStore) Enqueue(ctx context.Context, event outbox.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	event = outbox.NormalizeEvent(event, s.currentTime())

	if event.DedupeKey != "" && event.Status == outbox.StatusPending {
		return s.coalesce(ctx, event)
	}
	doc := outboxDoc{
		ID:            event.ID.String(),
		AggregateType: event.AggregateType,
		AggregateID:   event.AggregateID,
		EventType:     event.EventType,
		DedupeKey:     event.DedupeKey,
		Payload:       event.Payload,
		Status:        string(event.Status),
		RetryCount:    event.RetryCount,
		MaxRetries:    event.MaxRetries,
		LastError:     event.LastError,
		ScheduledAt:   event.ScheduledAt.UTC(),
		NextRetryAt:   event.NextRetryAt.UTC(),
		CreatedAt:     event.CreatedAt.UTC(),
	}
	if err := s.c.insertOne(ctx, doc); err != nil {
		return fmt.Errorf("mongo: failed to insert outbox event: %w", err)
	}
	return nil
}

func (s *OutboxStore) upsertCoalesce(ctx context.Context, dedupeKey string, update bson.D) error {
	filter := bson.D{
		{Key: "dedupe_key", Value: dedupeKey},
		{Key: "status", Value: string(outbox.StatusPending)},
	}
	var err error
	for range maxCoalesceAttempts {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		_, err = s.c.updateOne(ctx, filter, update, true)
		if !IsDuplicateKey(err) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("mongo: failed to coalesce outbox event: %w", err)
	}
	return nil
}

func (s *OutboxStore) coalesce(ctx context.Context, event outbox.Event) error {
	update := bson.D{
		{Key: "$set", Value: bson.D{
			{Key: "aggregate_type", Value: event.AggregateType},
			{Key: "aggregate_id", Value: event.AggregateID},
			{Key: "event_type", Value: event.EventType},
			{Key: "payload", Value: event.Payload},
			{Key: "retry_count", Value: 0},
			{Key: "last_error", Value: ""},
			{Key: "max_retries", Value: event.MaxRetries},
			{Key: "scheduled_at", Value: event.ScheduledAt.UTC()},
			{Key: "next_retry_at", Value: event.NextRetryAt.UTC()},
		}},
		{Key: "$setOnInsert", Value: bson.D{
			{Key: "_id", Value: event.ID.String()},
			{Key: "created_at", Value: event.CreatedAt.UTC()},
		}},
	}
	return s.upsertCoalesce(ctx, event.DedupeKey, update)
}

// FetchPendingBatch leases up to limit due events (capped at maxFetchLimit),
// reclaiming expired PROCESSING leases first and then claiming oldest PENDING events.
// When no custom clock is configured, comparisons and lease expiry use MongoDB server
// time ($$NOW / $dateAdd). If a mid-batch error occurs after one or more events were
// already leased, those claimed events are returned so they are not stranded in PROCESSING.
func (s *OutboxStore) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = defaultFetchLimit
	}
	if limit > maxFetchLimit {
		limit = maxFetchLimit
	}
	batch := make([]outbox.Event, 0, limit)
	reclaimExhausted := false
	for len(batch) < limit {
		if !reclaimExhausted {
			ev, found, err := s.claimOne(ctx, true)
			if err != nil {
				if len(batch) > 0 {
					return batch, nil
				}
				return nil, err
			}
			if found {
				batch = append(batch, ev)
				continue
			}
			reclaimExhausted = true
		}
		ev, found, err := s.claimOne(ctx, false)
		if err != nil {
			if len(batch) > 0 {
				return batch, nil
			}
			return nil, err
		}
		if !found {
			break
		}
		batch = append(batch, ev)
	}
	return batch, nil
}

func (s *OutboxStore) claimOne(ctx context.Context, expiredProcessing bool) (outbox.Event, bool, error) {
	filter, update, sort := s.buildClaimQuery(expiredProcessing)
	var doc outboxDoc
	found, err := s.c.findOneAndUpdate(ctx, filter, update, sort, &doc)
	if err != nil {
		return outbox.Event{}, false, fmt.Errorf("mongo: failed to fetch pending outbox events: %w", err)
	}
	if !found {
		return outbox.Event{}, false, nil
	}
	e, err := doc.event()
	if err != nil {
		return outbox.Event{}, false, err
	}
	return e, true, nil
}

func (s *OutboxStore) buildClaimQuery(expiredProcessing bool) (filter, update any, sort bson.D) {
	token := uuid.NewString()
	if expiredProcessing {
		sort = bson.D{{Key: "locked_until", Value: 1}, {Key: "created_at", Value: 1}}
	} else {
		sort = bson.D{{Key: "created_at", Value: 1}}
	}
	if s.now != nil {
		now := s.now().UTC()
		if expiredProcessing {
			filter = bson.D{
				{Key: "status", Value: string(outbox.StatusProcessing)},
				{Key: "locked_until", Value: bson.D{{Key: "$lte", Value: now}}},
				{Key: "next_retry_at", Value: bson.D{{Key: "$lte", Value: now}}},
			}
		} else {
			filter = bson.D{
				{Key: "status", Value: string(outbox.StatusPending)},
				{Key: "next_retry_at", Value: bson.D{{Key: "$lte", Value: now}}},
			}
		}
		update = bson.D{{Key: "$set", Value: bson.D{
			{Key: "status", Value: string(outbox.StatusProcessing)},
			{Key: "locked_until", Value: addTTL(now, s.lease)},
			{Key: "lease_token", Value: token},
		}}}
		return filter, update, sort
	}

	if expiredProcessing {
		filter = bson.D{
			{Key: "status", Value: string(outbox.StatusProcessing)},
			{Key: "locked_until", Value: bson.D{{Key: "$type", Value: "date"}}},
			{Key: "next_retry_at", Value: bson.D{{Key: "$type", Value: "date"}}},
			{Key: "$expr", Value: bson.D{{Key: "$and", Value: bson.A{
				bson.D{{Key: "$lte", Value: bson.A{"$locked_until", "$$NOW"}}},
				bson.D{{Key: "$lte", Value: bson.A{"$next_retry_at", "$$NOW"}}},
			}}}},
		}
	} else {
		filter = bson.D{
			{Key: "status", Value: string(outbox.StatusPending)},
			{Key: "next_retry_at", Value: bson.D{{Key: "$type", Value: "date"}}},
			serverExprCmp("$lte", "next_retry_at"),
		}
	}
	update = bson.A{bson.D{{Key: "$set", Value: bson.D{
		{Key: "status", Value: string(outbox.StatusProcessing)},
		{Key: "locked_until", Value: serverDateAddExpr(s.lease)},
		{Key: "lease_token", Value: token},
	}}}}
	return filter, update, sort
}

// MarkPublished marks the event PUBLISHED, enforcing lease fencing when a token is given.
func (s *OutboxStore) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	var set bson.D
	serverPipeline := s.now == nil
	if serverPipeline {
		set = bson.D{
			{Key: "status", Value: string(outbox.StatusPublished)},
			{Key: "published_at", Value: "$$NOW"},
		}
	} else {
		set = bson.D{
			{Key: "status", Value: string(outbox.StatusPublished)},
			{Key: "published_at", Value: s.now().UTC()},
		}
	}
	return s.transition(ctx, "mark outbox event as published", id, leaseToken,
		transitionUpdate{
			set:            set,
			unset:          []string{"locked_until", "lease_token", "last_error"},
			serverPipeline: serverPipeline,
		})
}

// MarkFailed increments RetryCount and reschedules the event, or dead-letters it when finalFail.
func (s *OutboxStore) MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error {
	status := outbox.StatusPending
	if finalFail {
		status = outbox.StatusDeadLetter
	}
	set := bson.D{
		{Key: "status", Value: string(status)},
		{Key: "last_error", Value: lastErr},
		{Key: "scheduled_at", Value: nextRetry.UTC()},
		{Key: "next_retry_at", Value: nextRetry.UTC()},
	}
	return s.transition(ctx, "update failed outbox event", id, leaseToken,
		transitionUpdate{set: set, incRetry: true, unset: []string{"locked_until", "lease_token"}, toPending: !finalFail})
}

// Reschedule returns a leased event to PENDING at nextAttemptAt without consuming a retry.
func (s *OutboxStore) Reschedule(ctx context.Context, id uuid.UUID, nextAttemptAt time.Time, reason string, leaseToken ...uuid.UUID) error {
	set := bson.D{
		{Key: "status", Value: string(outbox.StatusPending)},
		{Key: "last_error", Value: reason},
		{Key: "scheduled_at", Value: nextAttemptAt.UTC()},
		{Key: "next_retry_at", Value: nextAttemptAt.UTC()},
	}
	return s.transition(ctx, "reschedule outbox event", id, leaseToken,
		transitionUpdate{set: set, unset: []string{"locked_until", "lease_token"}, toPending: true})
}

// transitionUpdate describes a lifecycle write. toPending marks writes that return a
// PROCESSING event to PENDING and can therefore collide with the PENDING dedupe index.
type transitionUpdate struct {
	set            bson.D
	incRetry       bool
	unset          []string
	toPending      bool
	serverPipeline bool
}

func (t transitionUpdate) build(extraUnset ...string) any {
	if t.serverPipeline {
		unsetFields := make(bson.A, 0, len(t.unset)+len(extraUnset))
		for _, f := range t.unset {
			unsetFields = append(unsetFields, f)
		}
		for _, f := range extraUnset {
			unsetFields = append(unsetFields, f)
		}
		return bson.A{
			bson.D{{Key: "$set", Value: t.set}},
			bson.D{{Key: "$unset", Value: unsetFields}},
		}
	}
	update := bson.D{{Key: "$set", Value: t.set}}
	if t.incRetry {
		update = append(update, bson.E{Key: "$inc", Value: bson.D{{Key: "retry_count", Value: 1}}})
	}
	unset := make(bson.D, 0, len(t.unset)+len(extraUnset))
	for _, f := range t.unset {
		unset = append(unset, bson.E{Key: f, Value: ""})
	}
	for _, f := range extraUnset {
		unset = append(unset, bson.E{Key: f, Value: ""})
	}
	return append(update, bson.E{Key: "$unset", Value: unset})
}

// transition applies the update to a non-terminal event, fenced by the lease token when
// supplied. Terminal events (PUBLISHED, DEAD_LETTER) are excluded so unfenced retries
// or reschedules can never resurrect completed records.
// When a write returning the event to PENDING is rejected by the PENDING dedupe index
// because a newer PENDING event owns the key, the dedupe key is cleared and the write
// retried, mirroring the PostgreSQL adapter's livelock protection.
func (s *OutboxStore) transition(ctx context.Context, op string, id uuid.UUID, leaseToken []uuid.UUID, t transitionUpdate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	filter := bson.D{
		{Key: "_id", Value: id.String()},
		{Key: "status", Value: bson.D{{Key: "$nin", Value: bson.A{string(outbox.StatusPublished), string(outbox.StatusDeadLetter)}}}},
	}
	if len(leaseToken) > 0 && leaseToken[0] != uuid.Nil {
		filter = append(filter, bson.E{Key: "lease_token", Value: leaseToken[0].String()})
	}
	matched, err := s.c.updateOne(ctx, filter, t.build(), false)
	if t.toPending && IsDuplicateKey(err) {
		matched, err = s.c.updateOne(ctx, filter, t.build("dedupe_key"), false)
	}
	if err != nil {
		return fmt.Errorf("mongo: failed to %s: %w", op, err)
	}
	if matched == 0 {
		return outbox.ErrLeaseExpired
	}
	return nil
}
