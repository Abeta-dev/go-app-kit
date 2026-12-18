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

// DefaultOutboxCollection is the conventional collection name for outbox events.
const DefaultOutboxCollection = "outbox_events"

const (
	defaultOutboxLease = 60 * time.Second
	minOutboxLease     = 5 * time.Second
	defaultFetchLimit  = 50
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
	s := &OutboxStore{c: c, lease: defaultOutboxLease, now: time.Now}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// EnsureOutboxIndexes creates the polling index and the partial unique index that
// coalesces PENDING events sharing a DedupeKey.
func EnsureOutboxIndexes(ctx context.Context, coll *mdb.Collection) error {
	return ensureIndexes(ctx, coll, []indexSpec{
		{Keys: bson.D{{Key: "status", Value: 1}, {Key: "next_retry_at", Value: 1}, {Key: "created_at", Value: 1}}},
		{
			Keys:   bson.D{{Key: "dedupe_key", Value: 1}},
			Unique: true,
			PartialFilter: bson.D{
				{Key: "status", Value: string(outbox.StatusPending)},
				{Key: "dedupe_key", Value: bson.D{{Key: "$type", Value: "string"}}},
			},
		},
	})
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
	now := s.now().UTC()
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

func (s *OutboxStore) coalesce(ctx context.Context, event outbox.Event) error {
	filter := bson.D{
		{Key: "dedupe_key", Value: event.DedupeKey},
		{Key: "status", Value: string(outbox.StatusPending)},
	}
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
	_, err := s.c.updateOne(ctx, filter, update, true)
	if isDuplicateKey(err) {
		// A concurrent enqueue created the PENDING row between our match and upsert; the
		// retry now matches it and coalesces.
		_, err = s.c.updateOne(ctx, filter, update, true)
	}
	if err != nil {
		return fmt.Errorf("mongo: failed to coalesce outbox event: %w", err)
	}
	return nil
}

// FetchPendingBatch leases up to limit due events (oldest first), including events
// whose previous lease expired. Each event is claimed atomically with a fresh lease token.
func (s *OutboxStore) FetchPendingBatch(ctx context.Context, limit int) ([]outbox.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = defaultFetchLimit
	}
	sort := bson.D{{Key: "created_at", Value: 1}}
	batch := make([]outbox.Event, 0, limit)
	for len(batch) < limit {
		now := s.now().UTC()
		filter := bson.D{
			{Key: "next_retry_at", Value: bson.D{{Key: "$lte", Value: now}}},
			{Key: "$or", Value: bson.A{
				bson.D{{Key: "status", Value: string(outbox.StatusPending)}},
				bson.D{
					{Key: "status", Value: string(outbox.StatusProcessing)},
					{Key: "locked_until", Value: bson.D{{Key: "$lte", Value: now}}},
				},
			}},
		}
		update := bson.D{{Key: "$set", Value: bson.D{
			{Key: "status", Value: string(outbox.StatusProcessing)},
			{Key: "locked_until", Value: now.Add(s.lease)},
			{Key: "lease_token", Value: uuid.NewString()},
		}}}
		var doc outboxDoc
		found, err := s.c.findOneAndUpdate(ctx, filter, update, sort, &doc)
		if err != nil {
			return nil, fmt.Errorf("mongo: failed to fetch pending outbox events: %w", err)
		}
		if !found {
			break
		}
		e, err := doc.event()
		if err != nil {
			return nil, err
		}
		batch = append(batch, e)
	}
	return batch, nil
}

// MarkPublished marks the event PUBLISHED, enforcing lease fencing when a token is given.
func (s *OutboxStore) MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error {
	set := bson.D{
		{Key: "status", Value: string(outbox.StatusPublished)},
		{Key: "published_at", Value: s.now().UTC()},
	}
	return s.transition(ctx, "mark outbox event as published", id, leaseToken,
		transitionUpdate{set: set, unset: []string{"locked_until", "lease_token", "last_error"}})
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
	set       bson.D
	incRetry  bool
	unset     []string
	toPending bool
}

func (t transitionUpdate) build(extraUnset ...string) bson.D {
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

// transition applies the update to the event, fenced by the lease token when supplied.
// When a write returning the event to PENDING is rejected by the PENDING dedupe index
// because a newer PENDING event owns the key, the dedupe key is cleared and the write
// retried, mirroring the PostgreSQL adapter's livelock protection.
func (s *OutboxStore) transition(ctx context.Context, op string, id uuid.UUID, leaseToken []uuid.UUID, t transitionUpdate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	filter := bson.D{{Key: "_id", Value: id.String()}}
	if len(leaseToken) > 0 && leaseToken[0] != uuid.Nil {
		filter = append(filter, bson.E{Key: "lease_token", Value: leaseToken[0].String()})
	}
	matched, err := s.c.updateOne(ctx, filter, t.build(), false)
	if t.toPending && isDuplicateKey(err) {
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
