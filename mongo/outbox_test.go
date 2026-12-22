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
	if len(specs) != 4 {
		t.Fatalf("expected 4 outbox indexes, got %d", len(specs))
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
	// Index 2: Partial index for OldestDuePendingAt: {status: 1, next_retry_at: 1}
	dueKeys := specs[2].Keys
	if len(dueKeys) != 2 || dueKeys[0].Key != "status" || dueKeys[1].Key != "next_retry_at" {
		t.Fatalf("OldestDuePendingAt partial index missing: %v", dueKeys)
	}
	if len(specs[2].PartialFilter) != 1 || specs[2].PartialFilter[0].Value != string(outbox.StatusPending) {
		t.Fatalf("OldestDuePendingAt index must use PENDING partial filter: %v", specs[2].PartialFilter)
	}
	if !specs[3].Unique {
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

func TestOutboxEnqueueCoalesceAppend(t *testing.T) {
	var seenUpdate bson.D
	var seenUpsert bool
	f := &fakeColl{update: func(_, update any, upsert bool) (int64, error) {
		seenUpdate = update.(bson.D)
		seenUpsert = upsert
		return 1, nil
	}}
	s := testOutbox(f)
	ctx := context.Background()

	// Validation & context errors.
	if err := s.EnqueueCoalesceAppend(canceledCtx(), outbox.Event{DedupeKey: "k"}, CoalesceAppendOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
	if err := s.EnqueueCoalesceAppend(ctx, outbox.Event{DedupeKey: "   "}, CoalesceAppendOptions{}); !errors.Is(err, ErrEmptyDedupeKey) {
		t.Fatalf("empty dedupe key: %v", err)
	}
	for _, badField := range []string{"$push", "a.b", "bad field", "bad\nfield", "status", "lease_token", "_id"} {
		if err := s.EnqueueCoalesceAppend(ctx, outbox.Event{DedupeKey: "k"}, CoalesceAppendOptions{Field: badField}); !errors.Is(err, ErrInvalidCoalesceField) {
			t.Fatalf("bad field %q: expected ErrInvalidCoalesceField, got %v", badField, err)
		}
	}
	if err := s.EnqueueCoalesceAppend(ctx, outbox.Event{DedupeKey: "k"}, CoalesceAppendOptions{MaxItems: -1}); !errors.Is(err, ErrInvalidCoalesceMaxItems) {
		t.Fatalf("negative MaxItems: %v", err)
	}

	// Default field ("coalesced_items"), default MaxItems (100), nil Value -> event.Payload, sliding schedule.
	ev := outbox.Event{DedupeKey: " burst-1 ", AggregateType: "notify", AggregateID: "u1", EventType: "digest", Payload: []byte(`{"id":1}`)}
	if err := s.EnqueueCoalesceAppend(ctx, ev, CoalesceAppendOptions{}); err != nil || !seenUpsert {
		t.Fatalf("default EnqueueCoalesceAppend: err=%v upsert=%v", err, seenUpsert)
	}
	pushStage := seenUpdate[2].Value.(bson.D)
	if seenUpdate[2].Key != "$push" || pushStage[0].Key != defaultCoalesceField {
		t.Fatalf("expected $push on %q, got %v", defaultCoalesceField, seenUpdate[2])
	}
	pushSpec := pushStage[0].Value.(bson.D)
	if pushSpec[1].Key != "$slice" || pushSpec[1].Value != -DefaultMaxCoalescedItems {
		t.Fatalf("expected $slice -%d, got %v", DefaultMaxCoalescedItems, pushSpec)
	}

	// Custom field, explicit Value, capped MaxItems > 1000, KeepInitialSchedule=true puts schedule in $setOnInsert.
	if err := s.EnqueueCoalesceAppend(ctx, ev, CoalesceAppendOptions{
		Field:               "events",
		Value:               bson.D{{Key: "msg", Value: "hi"}},
		MaxItems:            5000,
		KeepInitialSchedule: true,
	}); err != nil {
		t.Fatalf("custom EnqueueCoalesceAppend: %v", err)
	}
	setOnInsert := seenUpdate[1].Value.(bson.D)
	if len(setOnInsert) != 4 || setOnInsert[2].Key != "scheduled_at" || setOnInsert[3].Key != "next_retry_at" {
		t.Fatalf("KeepInitialSchedule must place schedule in $setOnInsert: %v", setOnInsert)
	}
	pushSpec = seenUpdate[2].Value.(bson.D)[0].Value.(bson.D)
	if pushSpec[1].Value != -maxCoalescedItems {
		t.Fatalf("MaxItems must cap at %d: %v", maxCoalescedItems, pushSpec)
	}

	// E11000 retry on EnqueueCoalesceAppend succeeds on subsequent attempt.
	retryCalls := 0
	f.update = func(_, _ any, _ bool) (int64, error) {
		retryCalls++
		if retryCalls == 1 {
			return 0, dupKeyErr()
		}
		return 1, nil
	}
	if err := s.EnqueueCoalesceAppend(ctx, ev, CoalesceAppendOptions{}); err != nil || retryCalls != 2 {
		t.Fatalf("EnqueueCoalesceAppend E11000 retry: err=%v calls=%d", err, retryCalls)
	}

	// Mid-retry context cancellation inside upsertCoalesce aborts before issuing another update.
	midCtx, cancelMid := context.WithCancel(ctx)
	cancelCalls := 0
	f.update = func(_, _ any, _ bool) (int64, error) {
		cancelCalls++
		cancelMid()
		return 0, dupKeyErr()
	}
	if err := s.EnqueueCoalesceAppend(midCtx, ev, CoalesceAppendOptions{}); !errors.Is(err, context.Canceled) || cancelCalls != 1 {
		t.Fatalf("upsertCoalesce mid-retry cancel: err=%v calls=%d", err, cancelCalls)
	}

	// GetCoalescedItems companion reader: validation, missing doc/field, null field, happy decode, errors.
	eventID := uuid.New()
	var items []string
	if _, err := s.GetCoalescedItems(canceledCtx(), eventID, "", &items); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetCoalescedItems ctx: %v", err)
	}
	if _, err := s.GetCoalescedItems(ctx, eventID, "$bad", &items); !errors.Is(err, ErrInvalidCoalesceField) {
		t.Fatalf("GetCoalescedItems bad field: %v", err)
	}
	if found, err := s.GetCoalescedItems(ctx, eventID, "", &items); err != nil || found {
		t.Fatalf("GetCoalescedItems missing doc: found=%v err=%v", found, err)
	}
	f.onFindOne = func(_ any, _ bson.D, out any) (bool, error) {
		raw, _ := bson.Marshal(bson.D{{Key: "_id", Value: eventID.String()}, {Key: "coalesced_items", Value: nil}})
		*(out.(*bson.Raw)) = raw
		return true, nil
	}
	if found, err := s.GetCoalescedItems(ctx, eventID, "", &items); err != nil || found {
		t.Fatalf("GetCoalescedItems null field: found=%v err=%v", found, err)
	}
	f.onFindOne = func(_ any, _ bson.D, out any) (bool, error) {
		raw, _ := bson.Marshal(bson.D{{Key: "_id", Value: eventID.String()}, {Key: "items", Value: bson.A{"a", "b"}}})
		*(out.(*bson.Raw)) = raw
		return true, nil
	}
	if found, err := s.GetCoalescedItems(ctx, eventID, "items", &items); err != nil || !found || len(items) != 2 || items[0] != "a" || items[1] != "b" {
		t.Fatalf("GetCoalescedItems decode: found=%v items=%v err=%v", found, items, err)
	}
	var badDst int
	if _, err := s.GetCoalescedItems(ctx, eventID, "items", &badDst); err == nil {
		t.Fatal("GetCoalescedItems incompatible dst must fail")
	}
	f.onFindOne = func(any, bson.D, any) (bool, error) { return false, errBoom }
	if _, err := s.GetCoalescedItems(ctx, eventID, "items", &items); !errors.Is(err, errBoom) {
		t.Fatalf("GetCoalescedItems driver err: %v", err)
	}
}

func TestOutboxCancelPendingAndOldestDue(t *testing.T) {
	var seenDelFilter bson.D
	f := &fakeColl{
		delMany: func(filter any) (int64, error) {
			seenDelFilter = filter.(bson.D)
			return 3, nil
		},
	}
	s := testOutbox(f)
	ctx := context.Background()

	// Context cancellation & safe no-op on blank inputs.
	if _, err := s.CancelPendingByDedupeKey(canceledCtx(), "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("CancelPendingByDedupeKey ctx: %v", err)
	}
	if n, err := s.CancelPendingByDedupeKey(ctx, "   "); err != nil || n != 0 {
		t.Fatalf("blank dedupe key must no-op: n=%d err=%v", n, err)
	}
	if _, err := s.CancelPendingBySubject(canceledCtx(), "user", "u1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("CancelPendingBySubject ctx: %v", err)
	}
	if n, err := s.CancelPendingBySubject(ctx, "", "u1"); err != nil || n != 0 {
		t.Fatalf("blank aggregateType must no-op: n=%d err=%v", n, err)
	}
	if _, err := s.CancelPendingByFilter(canceledCtx(), bson.D{{Key: "event_type", Value: "x"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("CancelPendingByFilter ctx: %v", err)
	}
	for _, emptyF := range []bson.D{
		nil,
		{},
		{{Key: "$comment", Value: "only-comment"}},
	} {
		if _, err := s.CancelPendingByFilter(ctx, emptyF); !errors.Is(err, ErrEmptyFilter) {
			t.Fatalf("empty/comment-only filter %v must return ErrEmptyFilter: %v", emptyF, err)
		}
	}

	// Adversarial filter payloads (JS injection, $expr, empty keys, degenerate logical clauses, depth DoS).
	deep := bson.D{{Key: "a", Value: 1}}
	for range maxCancelFilterDepth + 2 {
		deep = bson.D{{Key: "$and", Value: bson.A{deep}}}
	}
	deepVal := any(bson.D{{Key: "k", Value: 1}})
	for range maxCancelFilterDepth + 2 {
		deepVal = bson.D{{Key: "nested", Value: deepVal}}
	}
	rawBadBytes, _ := bson.Marshal(bson.D{{Key: "$where", Value: "1==1"}})
	rawBad := bson.Raw(rawBadBytes)
	ptrBadDoc := &bson.D{{Key: "$where", Value: "true"}}
	ptrBadSlice := &bson.A{bson.D{{Key: "$where", Value: "true"}}}
	type whereStruct struct {
		Where string `bson:"$where"`
	}
	type nestedWhereStruct struct {
		Inner whereStruct `bson:"inner"`
	}
	unsafeFilters := []bson.D{
		{{Key: "$where", Value: "this.status == 'PENDING'"}},
		{{Key: "$function", Value: bson.D{{Key: "body", Value: "function(){return true;}"}}}},
		{{Key: "$accumulator", Value: bson.D{}}},
		{{Key: "$expr", Value: bson.D{{Key: "$eq", Value: bson.A{1, 1}}}}},
		{{Key: "$jsonSchema", Value: bson.D{}}},
		{{Key: "$regex", Value: "(a+)+$"}},
		{{Key: "event_type", Value: bson.D{{Key: "$regex", Value: "(a+)+$"}}}},
		{{Key: "event_type", Value: bson.D{{Key: "$REGEX", Value: ".*"}}}},
		{{Key: "event_type", Value: bson.Regex{Pattern: "(a+)+$", Options: "i"}}},
		{{Key: "script", Value: bson.JavaScript("this.status == 'PENDING'")}},
		{{Key: "script", Value: bson.CodeWithScope{Code: "1==1", Scope: bson.D{}}}},
		{{Key: "payload", Value: whereStruct{Where: "1==1"}}},
		{{Key: "payload", Value: nestedWhereStruct{Inner: whereStruct{Where: "1==1"}}}},
		{{Key: "$or", Value: []any{whereStruct{Where: "1==1"}}}},
		{{Key: "payload", Value: evilBSONMarshaler{}}},
		{{Key: "payload", Value: evilBSONValueMarshaler{}}},
		{{Key: "payload", Value: regexBSONValueMarshaler{}}},
		{{Key: "payload", Value: corruptBSONValueMarshaler{}}},
		{{Key: "payload", Value: badKeyArrayMarshaler{}}},
		{{Key: "$and", Value: badKeyArrayMarshaler{}}},
		{{Key: "payload", Value: badNullDocMarshaler{}}},
		{{Key: "payload", Value: trailingBytesDocMarshaler{}}},
		{{Key: "payload", Value: trailingBytesArrayMarshaler{}}},
		{{Key: "payload", Value: failingBSONMarshaler{}}},
		{{Key: "$comment", Value: bson.D{{Key: "$where", Value: "1==1"}}}, {Key: "aggregate_id", Value: "u1"}},
		{{Key: "$comment", Value: bson.D{{Key: "$regex", Value: ".*"}}}},
		{{Key: "$comment", Value: whereStruct{Where: "1==1"}}, {Key: "aggregate_id", Value: "u1"}},
		{{Key: "   ", Value: "x"}},
		{{Key: "$and", Value: bson.A{}}},
		{{Key: "$and", Value: "not-a-slice"}},
		{{Key: "$and", Value: bson.A{"not-a-doc"}}},
		{{Key: "$and", Value: bson.A{bson.D{}}}},
		{{Key: "$or", Value: []bson.D{{{Key: "$comment", Value: "noop"}}}}},
		{{Key: "$nor", Value: []bson.M{{"$where": "true"}}}},
		{{Key: "$and", Value: []any{bson.M{"$function": bson.M{}}}}},
		{{Key: "$and", Value: []map[string]any{{"$where": "true"}}}},
		{{Key: "$and", Value: ptrBadSlice}},
		{{Key: "payload", Value: bson.D{{Key: "  ", Value: 1}}}},
		{{Key: "payload", Value: bson.M{"$accumulator": bson.M{}}}},
		{{Key: "payload", Value: map[string]any{"$where": "1==1"}}},
		{{Key: "payload", Value: map[string]string{"$where": "1==1"}}},
		{{Key: "payload", Value: ptrBadDoc}},
		{{Key: "payload", Value: rawBad}},
		{{Key: "payload", Value: bson.RawValue{Type: bson.TypeEmbeddedDocument, Value: rawBad}}},
		{{Key: "payload", Value: bson.D{{Key: "$and", Value: bson.A{bson.D{}}}}}},
		{{Key: "payload", Value: bson.A{bson.M{"$where": "1"}}}},
		{{Key: "payload", Value: deepVal}},
		deep,
	}
	for i, badF := range unsafeFilters {
		if _, err := s.CancelPendingByFilter(ctx, badF); !errors.Is(err, ErrUnsafeFilter) {
			t.Fatalf("unsafe filter[%d] (%v) must return ErrUnsafeFilter, got %v", i, badF, err)
		}
	}

	// Corrupt raw BSON bytes (truncated, corrupt body, missing NUL terminator, trailing bytes, forged array keys)
	// are rejected fail-closed without panicking across document, array, and logical validators.
	truncatedRaw := bson.Raw{0xff, 0x00}
	corruptBodyRaw := bson.Raw{0x07, 0x00, 0x00, 0x00, 0x02, 'a', 0x00}
	missingNullRaw := bson.Raw{0x05, 0x00, 0x00, 0x00, 0xff}
	trailingBytesRaw := bson.Raw{0x05, 0x00, 0x00, 0x00, 0x00, 0x01}
	for _, badRaw := range []bson.Raw{truncatedRaw, corruptBodyRaw, missingNullRaw, trailingBytesRaw} {
		if err := validateCancelRawDoc(badRaw, 0); !errors.Is(err, ErrUnsafeFilter) {
			t.Fatalf("corrupt raw doc %x must return ErrUnsafeFilter, got %v", badRaw, err)
		}
		if err := validateCancelRawValue(bson.RawValue{Type: bson.TypeEmbeddedDocument, Value: badRaw}, 0); !errors.Is(err, ErrUnsafeFilter) {
			t.Fatalf("corrupt embedded doc %x must return ErrUnsafeFilter, got %v", badRaw, err)
		}
		if err := validateCancelRawValue(bson.RawValue{Type: bson.TypeArray, Value: badRaw}, 0); !errors.Is(err, ErrUnsafeFilter) {
			t.Fatalf("corrupt array value %x must return ErrUnsafeFilter, got %v", badRaw, err)
		}
		if err := validateCancelRawLogical(bson.RawValue{Type: bson.TypeArray, Value: badRaw}, 0); !errors.Is(err, ErrUnsafeFilter) {
			t.Fatalf("corrupt logical array %x must return ErrUnsafeFilter, got %v", badRaw, err)
		}
	}
	if err := validateCancelRawLogical(bson.RawValue{Type: bson.TypeArray, Value: rawBad}, maxCancelFilterDepth+1); !errors.Is(err, ErrUnsafeFilter) {
		t.Fatalf("logical array exceeding max depth must fail before scanning items: %v", err)
	}
	if err := validateCancelRawDoc(rawBad, maxCancelFilterDepth+1); !errors.Is(err, ErrUnsafeFilter) {
		t.Fatalf("raw doc exceeding max depth must fail closed: %v", err)
	}

	// Stateful bson.Marshaler TOCTOU defense: CancelPendingByFilter marshals ONCE and sends
	// the exact validated bson.Raw bytes to deleteMany, so a second-call payload switch cannot happen.
	stateful := &statefulToggleMarshaler{}
	if n, err := s.CancelPendingByFilter(ctx, bson.D{{Key: "meta", Value: stateful}}); err != nil || n != 3 {
		t.Fatalf("stateful benign first-marshal filter failed: n=%d err=%v", n, err)
	}
	if stateful.calls != 1 {
		t.Fatalf("CancelPendingByFilter must marshal filter exactly once, got %d calls", stateful.calls)
	}
	wireBytes, err := bson.Marshal(seenDelFilter)
	if err != nil {
		t.Fatalf("wire marshal of scoped cancel filter failed: %v", err)
	}
	if err := validateCancelRawDoc(bson.Raw(wireBytes), 0); err != nil {
		t.Fatalf("wire-marshaled cancel filter failed validation: %v", err)
	}
	if stateful.calls != 1 {
		t.Fatalf("wire marshal of scoped cancel filter must reuse validated bson.Raw without re-calling Marshaler, got %d calls", stateful.calls)
	}

	// Happy paths verify $and intersection with status == PENDING (including nested valid logical + $comment).
	if n, err := s.CancelPendingByDedupeKey(ctx, " dedupe-1 "); err != nil || n != 3 || seenDelFilter[0].Key != "$and" {
		t.Fatalf("CancelPendingByDedupeKey: n=%d err=%v filter=%v", n, err, seenDelFilter)
	}
	if n, err := s.CancelPendingBySubject(ctx, " user ", " u-42 "); err != nil || n != 3 {
		t.Fatalf("CancelPendingBySubject: n=%d err=%v", n, err)
	}
	var nilDocPtr *bson.D
	var nilSlicePtr *bson.A
	validComplex := bson.D{
		{Key: "$comment", Value: "tenant-erasure"},
		{Key: "$or", Value: []bson.D{
			{{Key: "aggregate_id", Value: "u1"}},
			{{Key: "event_type", Value: bson.D{{Key: "$in", Value: bson.A{"promo", "digest"}}}}},
		}},
		{Key: "items", Value: bson.D{{Key: "$elemMatch", Value: bson.D{
			{Key: "$and", Value: []bson.M{{"kind": "sms"}}},
		}}}},
		{Key: "optional_nil", Value: nil},
		{Key: "optional_doc_ptr", Value: nilDocPtr},
		{Key: "optional_slice_ptr", Value: nilSlicePtr},
		{Key: "raw_tag", Value: []byte("ok")},
	}
	if n, err := s.CancelPendingByFilter(ctx, validComplex); err != nil || n != 3 {
		t.Fatalf("CancelPendingByFilter complex valid: n=%d err=%v", n, err)
	}

	f.delMany = func(any) (int64, error) { return 0, errBoom }
	if _, err := s.CancelPendingByDedupeKey(ctx, "k"); !errors.Is(err, errBoom) {
		t.Fatalf("CancelPendingByDedupeKey err: %v", err)
	}

	// OldestDuePendingAt: canceled, empty, found (explicit now, custom clock, wall clock without $expr), driver err.
	if _, _, err := s.OldestDuePendingAt(canceledCtx(), fixedNow); !errors.Is(err, context.Canceled) {
		t.Fatalf("OldestDuePendingAt ctx: %v", err)
	}
	if ts, ok, err := s.OldestDuePendingAt(ctx, fixedNow); err != nil || ok || !ts.IsZero() {
		t.Fatalf("empty OldestDuePendingAt: ts=%v ok=%v err=%v", ts, ok, err)
	}
	dueAt := fixedNow.Add(-5 * time.Minute)
	var seenFindFilter bson.D
	var seenSort bson.D
	f.onFindOne = func(filter any, sort bson.D, out any) (bool, error) {
		seenFindFilter = filter.(bson.D)
		seenSort = sort
		out.(*outboxDoc).NextRetryAt = dueAt
		return true, nil
	}
	if ts, ok, err := s.OldestDuePendingAt(ctx, fixedNow); err != nil || !ok || !ts.Equal(dueAt) || seenSort[0].Key != "next_retry_at" {
		t.Fatalf("explicit now OldestDuePendingAt: ts=%v ok=%v err=%v sort=%v", ts, ok, err, seenSort)
	}
	// Zero now with custom store clock uses index-bounded {status, next_retry_at: {$lte: cutoff}} (no $expr).
	if ts, ok, err := s.OldestDuePendingAt(ctx, time.Time{}); err != nil || !ok || !ts.Equal(dueAt) || len(seenFindFilter) != 2 || seenFindFilter[1].Key != "next_retry_at" {
		t.Fatalf("store clock OldestDuePendingAt: ts=%v ok=%v err=%v filter=%v", ts, ok, err, seenFindFilter)
	}
	// Zero now without custom clock also uses index-bounded {status, next_retry_at: {$lte: now}} (zero $expr scan!).
	serverStore := newOutboxStore(f)
	if ts, ok, err := serverStore.OldestDuePendingAt(ctx, time.Time{}); err != nil || !ok || !ts.Equal(dueAt) || len(seenFindFilter) != 2 || seenFindFilter[1].Key != "next_retry_at" {
		t.Fatalf("wall clock OldestDuePendingAt: ts=%v ok=%v err=%v filter=%v", ts, ok, err, seenFindFilter)
	}
	f.onFindOne = func(any, bson.D, any) (bool, error) { return false, errBoom }
	if _, _, err := s.OldestDuePendingAt(ctx, fixedNow); !errors.Is(err, errBoom) {
		t.Fatalf("OldestDuePendingAt err: %v", err)
	}
}

var (
	_ bson.Marshaler      = evilBSONMarshaler{}
	_ bson.ValueMarshaler = evilBSONValueMarshaler{}
	_ bson.ValueMarshaler = regexBSONValueMarshaler{}
	_ bson.Marshaler      = failingBSONMarshaler{}
	_ bson.Marshaler      = (*statefulToggleMarshaler)(nil)
)

type evilBSONMarshaler struct{}

func (evilBSONMarshaler) MarshalBSON() ([]byte, error) {
	return bson.Marshal(bson.D{{Key: "$where", Value: "1==1"}})
}

type evilBSONValueMarshaler struct{}

func (evilBSONValueMarshaler) MarshalBSONValue() (byte, []byte, error) {
	raw, err := bson.Marshal(bson.D{{Key: "$where", Value: "1==1"}})
	return byte(bson.TypeEmbeddedDocument), raw, err
}

type regexBSONValueMarshaler struct{}

func (regexBSONValueMarshaler) MarshalBSONValue() (byte, []byte, error) {
	t, data, err := bson.MarshalValue(bson.Regex{Pattern: "(a+)+$"})
	return byte(t), data, err
}

type corruptBSONValueMarshaler struct{}

func (corruptBSONValueMarshaler) MarshalBSONValue() (byte, []byte, error) {
	return byte(bson.TypeEmbeddedDocument), []byte{0x07, 0x00, 0x00, 0x00, 0x02, 'a', 0x00}, nil
}

type badKeyArrayMarshaler struct{}

func (badKeyArrayMarshaler) MarshalBSONValue() (byte, []byte, error) {
	raw, err := bson.Marshal(bson.D{{Key: "$where", Value: "1==1"}})
	return byte(bson.TypeArray), raw, err
}

type badNullDocMarshaler struct{}

func (badNullDocMarshaler) MarshalBSONValue() (byte, []byte, error) {
	return byte(bson.TypeEmbeddedDocument), []byte{0x05, 0x00, 0x00, 0x00, 0xff}, nil
}

type trailingBytesDocMarshaler struct{}

func (trailingBytesDocMarshaler) MarshalBSONValue() (byte, []byte, error) {
	return byte(bson.TypeEmbeddedDocument), []byte{0x05, 0x00, 0x00, 0x00, 0x00, 0x01}, nil
}

type trailingBytesArrayMarshaler struct{}

func (trailingBytesArrayMarshaler) MarshalBSONValue() (byte, []byte, error) {
	return byte(bson.TypeArray), []byte{0x05, 0x00, 0x00, 0x00, 0x00, 0x01}, nil
}

type failingBSONMarshaler struct{}

func (failingBSONMarshaler) MarshalBSON() ([]byte, error) {
	return nil, errors.New("marshal failed")
}

type statefulToggleMarshaler struct {
	calls int
}

func (m *statefulToggleMarshaler) MarshalBSON() ([]byte, error) {
	m.calls++
	if m.calls == 1 {
		return bson.Marshal(bson.D{{Key: "kind", Value: "safe"}})
	}
	return bson.Marshal(bson.D{{Key: "$where", Value: "1==1"}})
}
