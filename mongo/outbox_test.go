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
	if s.LeaseDuration() != defaultOutboxLease {
		t.Fatalf("default lease: %v", s.LeaseDuration())
	}
	if s.now != nil {
		t.Fatal("default clock must stay nil so MongoDB server $$NOW is used")
	}
	if s.currentTime().IsZero() {
		t.Fatal("currentTime fallback must return live UTC time")
	}
	WithOutboxLeaseDuration(time.Minute)(s)
	if s.LeaseDuration() != time.Minute {
		t.Fatalf("lease: %v", s.LeaseDuration())
	}
	WithOutboxLeaseDuration(time.Second)(s)
	if s.LeaseDuration() != minOutboxLease {
		t.Fatalf("clamped lease: %v", s.LeaseDuration())
	}
	WithOutboxLeaseDuration(0)(s)
	if s.LeaseDuration() != minOutboxLease {
		t.Fatalf("non-positive must be ignored: %v", s.LeaseDuration())
	}
}

func TestOutboxIndexSpecsESR(t *testing.T) {
	specs := outboxIndexSpecs()
	if len(specs) != 3 {
		t.Fatalf("expected 3 outbox indexes, got %d", len(specs))
	}
	// Index 0: ESR partial index for PENDING: {status: 1, created_at: 1, next_retry_at: 1}
	pendingKeys := specs[0].Keys
	if len(pendingKeys) != 3 || pendingKeys[0].Key != "status" || pendingKeys[1].Key != "created_at" || pendingKeys[2].Key != "next_retry_at" {
		t.Fatalf("PENDING index violates ESR rule: %v", pendingKeys)
	}
	if len(specs[0].PartialFilter) != 1 || specs[0].PartialFilter[0].Value != string(outbox.StatusPending) {
		t.Fatalf("PENDING index must use partial filter: %v", specs[0].PartialFilter)
	}
	// Index 1: ESR partial index for PROCESSING: {status: 1, locked_until: 1, created_at: 1}
	procKeys := specs[1].Keys
	if len(procKeys) != 3 || procKeys[0].Key != "status" || procKeys[1].Key != "locked_until" || procKeys[2].Key != "created_at" {
		t.Fatalf("PROCESSING index violates ESR rule: %v", procKeys)
	}
	if len(specs[1].PartialFilter) != 1 || specs[1].PartialFilter[0].Value != string(outbox.StatusProcessing) {
		t.Fatalf("PROCESSING index must use partial filter: %v", specs[1].PartialFilter)
	}
	if !specs[2].Unique {
		t.Fatal("dedupe_key index must be unique")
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

	// Bounded retry loop handles repeated E11000 races up to maxCoalesceAttempts.
	calls = 0
	f.update = func(_, _ any, _ bool) (int64, error) {
		calls++
		if calls < maxCoalesceAttempts {
			return 0, dupKeyErr()
		}
		return 1, nil
	}
	if err := s.Enqueue(context.Background(), ev); err != nil || calls != maxCoalesceAttempts {
		t.Fatalf("bounded race retry: err=%v calls=%d want=%d", err, calls, maxCoalesceAttempts)
	}

	calls = 0
	f.update = func(_, _ any, _ bool) (int64, error) {
		calls++
		return 0, dupKeyErr()
	}
	if err := s.Enqueue(context.Background(), ev); err == nil || calls != maxCoalesceAttempts {
		t.Fatalf("exhausted retries must error after %d attempts: err=%v calls=%d", maxCoalesceAttempts, err, calls)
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
	f := &fakeColl{fau: func(filter, update any, sort bson.D, out any) (bool, error) {
		status := filter.(bson.D)[0].Value
		if status == string(outbox.StatusProcessing) {
			if len(sort) != 2 || sort[0].Key != "locked_until" || sort[1].Key != "created_at" {
				t.Fatalf("expired PROCESSING reclaim must match ESR sort: %v", sort)
			}
			return false, nil
		}
		gotUpdate = update.(bson.D)
		if len(sort) != 1 || sort[0].Key != "created_at" {
			t.Fatalf("PENDING claim must sort oldest first: %v", sort)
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

	// Expired PROCESSING events are reclaimed before PENDING events.
	reclaimedID := uuid.New()
	pendingID := uuid.New()
	reclaimedSent := false
	pendingSent := false
	f.fau = func(filter, _ any, _ bson.D, out any) (bool, error) {
		if filter.(bson.D)[0].Value == string(outbox.StatusProcessing) && !reclaimedSent {
			reclaimedSent = true
			*(out.(*outboxDoc)) = outboxDoc{ID: reclaimedID.String(), Status: "PROCESSING"}
			return true, nil
		}
		if filter.(bson.D)[0].Value == string(outbox.StatusPending) && !pendingSent {
			pendingSent = true
			*(out.(*outboxDoc)) = outboxDoc{ID: pendingID.String(), Status: "PROCESSING"}
			return true, nil
		}
		return false, nil
	}
	batch, err = s.FetchPendingBatch(context.Background(), 5)
	if err != nil || len(batch) != 2 || batch[0].ID != reclaimedID || batch[1].ID != pendingID {
		t.Fatalf("reclaim order: %v %v", batch, err)
	}

	// limit stops the loop, limit<=0 uses defaultFetchLimit, limit>maxFetchLimit is capped.
	f.fau = func(filter, _ any, _ bson.D, out any) (bool, error) {
		if filter.(bson.D)[0].Value == string(outbox.StatusProcessing) {
			return false, nil
		}
		*(out.(*outboxDoc)) = outboxDoc{ID: uuid.NewString()}
		return true, nil
	}
	if batch, err := s.FetchPendingBatch(context.Background(), 2); err != nil || len(batch) != 2 {
		t.Fatalf("limit: %v %v", batch, err)
	}
	if batch, err := s.FetchPendingBatch(context.Background(), 0); err != nil || len(batch) != defaultFetchLimit {
		t.Fatalf("default limit: %d %v", len(batch), err)
	}
	if batch, err := s.FetchPendingBatch(context.Background(), maxFetchLimit+500); err != nil || len(batch) != maxFetchLimit {
		t.Fatalf("capped limit: got %d want %d err=%v", len(batch), maxFetchLimit, err)
	}

	// Error on first event propagates; invalid ID or lease token fails.
	f.fau = func(_, _ any, _ bson.D, _ any) (bool, error) { return false, errBoom }
	if _, err := s.FetchPendingBatch(context.Background(), 1); !errors.Is(err, errBoom) {
		t.Fatalf("driver err on reclaim: %v", err)
	}
	f.fau = func(filter, _ any, _ bson.D, _ any) (bool, error) {
		if filter.(bson.D)[0].Value == string(outbox.StatusProcessing) {
			return false, nil
		}
		return false, errBoom
	}
	if _, err := s.FetchPendingBatch(context.Background(), 1); !errors.Is(err, errBoom) {
		t.Fatalf("driver err on pending: %v", err)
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

func TestOutboxFetchMidBatchErrorDoesNotStrandLeasedEvents(t *testing.T) {
	id1, id2 := uuid.New(), uuid.New()
	// Case 1: Mid-batch error while reclaiming PROCESSING events returns already-claimed events.
	calls := 0
	f := &fakeColl{fau: func(filter, _ any, _ bson.D, out any) (bool, error) {
		calls++
		if calls == 1 {
			*(out.(*outboxDoc)) = outboxDoc{ID: id1.String(), Status: "PROCESSING"}
			return true, nil
		}
		return false, errBoom
	}}
	s := testOutbox(f)
	batch, err := s.FetchPendingBatch(context.Background(), 5)
	if err != nil || len(batch) != 1 || batch[0].ID != id1 {
		t.Fatalf("mid-reclaim error must return leased prefix without stranding: batch=%v err=%v", batch, err)
	}

	// Case 2: Mid-batch error while claiming PENDING events returns already-claimed events.
	pendingCalls := 0
	f.fau = func(filter, _ any, _ bson.D, out any) (bool, error) {
		if filter.(bson.D)[0].Value == string(outbox.StatusProcessing) {
			return false, nil
		}
		pendingCalls++
		switch pendingCalls {
		case 1:
			*(out.(*outboxDoc)) = outboxDoc{ID: id1.String(), Status: "PROCESSING"}
			return true, nil
		case 2:
			*(out.(*outboxDoc)) = outboxDoc{ID: id2.String(), Status: "PROCESSING"}
			return true, nil
		default:
			return false, errBoom
		}
	}
	batch, err = s.FetchPendingBatch(context.Background(), 5)
	if err != nil || len(batch) != 2 || batch[0].ID != id1 || batch[1].ID != id2 {
		t.Fatalf("mid-pending error must return leased prefix without stranding: batch=%v err=%v", batch, err)
	}
}

func TestOutboxServerTimeExpressions(t *testing.T) {
	var seenFilters []bson.D
	var seenUpdates []any
	f := &fakeColl{
		fau: func(filter, update any, _ bson.D, _ any) (bool, error) {
			seenFilters = append(seenFilters, filter.(bson.D))
			seenUpdates = append(seenUpdates, update)
			return false, nil
		},
		update: func(_, update any, _ bool) (int64, error) {
			seenUpdates = append(seenUpdates, update)
			return 1, nil
		},
	}
	// No WithOutboxClock -> uses MongoDB server $$NOW and $dateAdd pipelines.
	s := newOutboxStore(f)
	if _, err := s.FetchPendingBatch(context.Background(), 5); err != nil {
		t.Fatal(err)
	}
	if len(seenFilters) != 2 {
		t.Fatalf("expected 2 server-time filters (PROCESSING + PENDING), got %d", len(seenFilters))
	}
	for i, fl := range seenFilters {
		hasExpr := false
		for _, elem := range fl {
			if elem.Key == "$expr" {
				hasExpr = true
			}
		}
		if !hasExpr {
			t.Fatalf("filter[%d] must use server $expr/$$NOW: %v", i, fl)
		}
		if _, ok := seenUpdates[i].(bson.A); !ok {
			t.Fatalf("update[%d] must use aggregation pipeline for $dateAdd: %T", i, seenUpdates[i])
		}
	}

	if err := s.MarkPublished(context.Background(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, ok := seenUpdates[len(seenUpdates)-1].(bson.A); !ok {
		t.Fatalf("MarkPublished without custom clock must use server $$NOW pipeline: %T", seenUpdates[len(seenUpdates)-1])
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
	// Filter has _id, terminal-status $nin guard, and lease_token.
	if len(filters[0]) != 3 || filters[0][1].Key != "status" || filters[0][2].Value != tok.String() {
		t.Fatalf("fenced filter must include terminal-status guard and lease_token: %v", filters[0])
	}
	if err := s.MarkPublished(ctx, id); err != nil {
		t.Fatal(err)
	}
	if len(filters[1]) != 2 || filters[1][1].Key != "status" {
		t.Fatalf("unfenced filter must still guard terminal statuses: %v", filters[1])
	}
	if err := s.MarkPublished(ctx, id, uuid.Nil); err != nil || len(filters[2]) != 2 {
		t.Fatalf("nil token must be unfenced with terminal status guard: %v", err)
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
		t.Fatalf("terminal/fencing miss: %v", err)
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

	// Regression: serverPipeline transitionUpdate.build must append extraUnset fields to $unset stage.
	tu := transitionUpdate{
		set:            bson.D{{Key: "status", Value: string(outbox.StatusPending)}},
		unset:          []string{"locked_until", "lease_token"},
		serverPipeline: true,
	}
	pipeline, ok := tu.build("dedupe_key").(bson.A)
	if !ok || len(pipeline) != 2 {
		t.Fatalf("expected 2-stage server pipeline, got %#v", pipeline)
	}
	unsetStage := pipeline[1].(bson.D)
	unsetArr := unsetStage[0].Value.(bson.A)
	if len(unsetArr) != 3 || unsetArr[2] != "dedupe_key" {
		t.Fatalf("serverPipeline build dropped extraUnset fields: got %#v", unsetArr)
	}
}
