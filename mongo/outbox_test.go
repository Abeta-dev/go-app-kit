package mongo

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/outbox"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
)

var fixedNow = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func testOutbox(f *fakeColl, opts ...OutboxOption) *OutboxStore {
	return newOutboxStore(f, append([]OutboxOption{WithOutboxClock(func() time.Time { return fixedNow })}, opts...)...)
}

func TestOutboxOptions(t *testing.T) {
	s := newOutboxStore(&fakeColl{}, nil, WithOutboxClock(nil))
	if s.lease != defaultOutboxLease {
		t.Fatalf("default lease: %v", s.lease)
	}
	WithOutboxLeaseDuration(time.Minute)(s)
	if s.lease != time.Minute {
		t.Fatalf("lease: %v", s.lease)
	}
	WithOutboxLeaseDuration(time.Second)(s)
	if s.lease != minOutboxLease {
		t.Fatalf("clamped lease: %v", s.lease)
	}
	WithOutboxLeaseDuration(0)(s)
	if s.lease != minOutboxLease {
		t.Fatalf("non-positive must be ignored: %v", s.lease)
	}
}

func TestOutboxEnqueuePlain(t *testing.T) {
	var got outboxDoc
	f := &fakeColl{insert: func(doc any) error { got = doc.(outboxDoc); return nil }}
	s := testOutbox(f)
	if err := s.Enqueue(context.Background(), outbox.Event{AggregateType: "a", EventType: "e", Payload: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if got.Status != string(outbox.StatusPending) || got.ID == "" || !got.CreatedAt.Equal(fixedNow) ||
		!got.ScheduledAt.Equal(fixedNow) || !got.NextRetryAt.Equal(fixedNow) {
		t.Fatalf("defaults not applied: %+v", got)
	}

	id := uuid.New()
	later := fixedNow.Add(time.Hour)
	ev := outbox.Event{ID: id, Status: outbox.StatusPublished, DedupeKey: "k", CreatedAt: fixedNow.Add(-time.Hour), ScheduledAt: later, NextRetryAt: later}
	if err := s.Enqueue(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if got.ID != id.String() || got.DedupeKey != "k" || !got.NextRetryAt.Equal(later) {
		t.Fatalf("explicit fields must be preserved (non-PENDING never coalesces): %+v", got)
	}

	f.insert = func(any) error { return errBoom }
	if err := s.Enqueue(context.Background(), outbox.Event{}); !errors.Is(err, errBoom) {
		t.Fatalf("insert err: %v", err)
	}
	if err := s.Enqueue(canceledCtx(), outbox.Event{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}

func TestOutboxEnqueueCoalesce(t *testing.T) {
	calls := 0
	var upsert bool
	f := &fakeColl{update: func(filter, _ any, u bool) (int64, error) {
		calls++
		upsert = u
		return 1, nil
	}}
	s := testOutbox(f)
	ev := outbox.Event{DedupeKey: "k", EventType: "e"}
	if err := s.Enqueue(context.Background(), ev); err != nil || calls != 1 || !upsert {
		t.Fatalf("coalesce: %v calls=%d upsert=%v", err, calls, upsert)
	}

	calls = 0
	f.update = func(_, _ any, _ bool) (int64, error) {
		calls++
		if calls == 1 {
			return 0, dupKeyErr()
		}
		return 1, nil
	}
	if err := s.Enqueue(context.Background(), ev); err != nil || calls != 2 {
		t.Fatalf("race retry: %v calls=%d", err, calls)
	}

	f.update = func(_, _ any, _ bool) (int64, error) { return 0, errBoom }
	if err := s.Enqueue(context.Background(), ev); !errors.Is(err, errBoom) {
		t.Fatalf("coalesce err: %v", err)
	}
}

func TestOutboxFetchPendingBatch(t *testing.T) {
	tok := uuid.New()
	id1, id2 := uuid.New(), uuid.New()
	locked := fixedNow.Add(time.Minute)
	docs := []outboxDoc{
		{ID: id1.String(), Status: "PROCESSING", LeaseToken: tok.String(), LockedUntil: &locked},
		{ID: id2.String(), Status: "PROCESSING"},
	}
	n := 0
	var gotUpdate bson.D
	f := &fakeColl{fau: func(_, update any, sort bson.D, out any) (bool, error) {
		gotUpdate = update.(bson.D)
		if len(sort) != 1 || sort[0].Key != "created_at" {
			t.Fatalf("must claim oldest first: %v", sort)
		}
		if n >= len(docs) {
			return false, nil
		}
		*(out.(*outboxDoc)) = docs[n]
		n++
		return true, nil
	}}
	s := testOutbox(f)
	batch, err := s.FetchPendingBatch(context.Background(), 5)
	if err != nil || len(batch) != 2 {
		t.Fatalf("batch: %v %v", batch, err)
	}
	if batch[0].ID != id1 || batch[0].LeaseToken == nil || *batch[0].LeaseToken != tok || batch[1].LeaseToken != nil {
		t.Fatalf("decode: %+v", batch)
	}
	set := gotUpdate[0].Value.(bson.D)
	if !set[1].Value.(time.Time).Equal(fixedNow.Add(defaultOutboxLease)) {
		t.Fatalf("lease expiry: %v", set)
	}

	// limit stops the loop even when more rows exist; limit<=0 uses the default.
	n = 0
	f.fau = func(_, _ any, _ bson.D, out any) (bool, error) {
		*(out.(*outboxDoc)) = outboxDoc{ID: uuid.NewString()}
		return true, nil
	}
	if batch, err := s.FetchPendingBatch(context.Background(), 2); err != nil || len(batch) != 2 {
		t.Fatalf("limit: %v %v", batch, err)
	}
	if batch, err := s.FetchPendingBatch(context.Background(), 0); err != nil || len(batch) != defaultFetchLimit {
		t.Fatalf("default limit: %d %v", len(batch), err)
	}

	f.fau = func(_, _ any, _ bson.D, _ any) (bool, error) { return false, errBoom }
	if _, err := s.FetchPendingBatch(context.Background(), 1); !errors.Is(err, errBoom) {
		t.Fatalf("driver err: %v", err)
	}
	f.fau = func(_, _ any, _ bson.D, out any) (bool, error) {
		*(out.(*outboxDoc)) = outboxDoc{ID: "not-a-uuid"}
		return true, nil
	}
	if _, err := s.FetchPendingBatch(context.Background(), 1); err == nil {
		t.Fatal("invalid id must fail")
	}
	f.fau = func(_, _ any, _ bson.D, out any) (bool, error) {
		*(out.(*outboxDoc)) = outboxDoc{ID: uuid.NewString(), LeaseToken: "bad"}
		return true, nil
	}
	if _, err := s.FetchPendingBatch(context.Background(), 1); err == nil {
		t.Fatal("invalid lease token must fail")
	}
	if _, err := s.FetchPendingBatch(canceledCtx(), 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}

func TestOutboxTransitions(t *testing.T) {
	id, tok := uuid.New(), uuid.New()
	var filters []bson.D
	var updates []bson.D
	matched := int64(1)
	f := &fakeColl{update: func(filter, update any, _ bool) (int64, error) {
		filters = append(filters, filter.(bson.D))
		updates = append(updates, update.(bson.D))
		return matched, nil
	}}
	s := testOutbox(f)
	ctx := context.Background()

	if err := s.MarkPublished(ctx, id, tok); err != nil {
		t.Fatal(err)
	}
	if len(filters[0]) != 2 || filters[0][1].Value != tok.String() {
		t.Fatalf("fenced filter: %v", filters[0])
	}
	if err := s.MarkPublished(ctx, id); err != nil {
		t.Fatal(err)
	}
	if len(filters[1]) != 1 {
		t.Fatalf("unfenced filter: %v", filters[1])
	}
	if err := s.MarkPublished(ctx, id, uuid.Nil); err != nil || len(filters[2]) != 1 {
		t.Fatalf("nil token must be unfenced: %v", err)
	}

	next := fixedNow.Add(time.Minute)
	if err := s.MarkFailed(ctx, id, "oops", next, false, tok); err != nil {
		t.Fatal(err)
	}
	last := updates[len(updates)-1]
	if last[0].Value.(bson.D)[0].Value != string(outbox.StatusPending) || last[1].Key != "$inc" {
		t.Fatalf("retryable failure: %v", last)
	}
	if err := s.MarkFailed(ctx, id, "dead", next, true); err != nil {
		t.Fatal(err)
	}
	last = updates[len(updates)-1]
	if last[0].Value.(bson.D)[0].Value != string(outbox.StatusDeadLetter) {
		t.Fatalf("final failure: %v", last)
	}
	if err := s.Reschedule(ctx, id, next, "later"); err != nil {
		t.Fatal(err)
	}

	matched = 0
	if err := s.MarkPublished(ctx, id, tok); !errors.Is(err, outbox.ErrLeaseExpired) {
		t.Fatalf("fencing miss: %v", err)
	}
	if err := s.MarkFailed(ctx, id, "x", next, false); !errors.Is(err, outbox.ErrLeaseExpired) {
		t.Fatalf("fencing miss: %v", err)
	}
	if err := s.Reschedule(canceledCtx(), id, next, "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
	f.update = func(_, _ any, _ bool) (int64, error) { return 0, errBoom }
	if err := s.MarkPublished(ctx, id); !errors.Is(err, errBoom) {
		t.Fatalf("driver err: %v", err)
	}
	// A dedupe collision on a non-PENDING-returning write is not retried.
	f.update = func(_, _ any, _ bool) (int64, error) { return 0, dupKeyErr() }
	if err := s.MarkFailed(ctx, id, "dead", next, true); err == nil {
		t.Fatal("dead-letter write must not swallow duplicate-key errors")
	}
}

func TestOutboxDedupeLivelockProtection(t *testing.T) {
	id := uuid.New()
	var updates []bson.D
	f := &fakeColl{}
	s := testOutbox(f)
	next := fixedNow.Add(time.Minute)

	f.update = func(_, update any, _ bool) (int64, error) {
		updates = append(updates, update.(bson.D))
		if len(updates) == 1 {
			return 0, dupKeyErr()
		}
		return 1, nil
	}
	if err := s.Reschedule(context.Background(), id, next, "later"); err != nil {
		t.Fatal(err)
	}
	if len(updates) != 2 {
		t.Fatalf("expected one retry, got %d writes", len(updates))
	}
	unset := updates[1][len(updates[1])-1].Value.(bson.D)
	if unset[len(unset)-1].Key != "dedupe_key" {
		t.Fatalf("retry must clear dedupe_key: %v", unset)
	}

	updates = nil
	f.update = func(_, update any, _ bool) (int64, error) {
		updates = append(updates, update.(bson.D))
		return 0, dupKeyErr()
	}
	if err := s.MarkFailed(context.Background(), id, "x", next, false); err == nil {
		t.Fatal("persistent duplicate must surface")
	}
}
