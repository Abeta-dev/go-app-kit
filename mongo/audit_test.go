package mongo

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// appendOnlyFake satisfies ONLY appendReader (no updateOne/findOneAndUpdate/deleteOne),
// proving at compile time that AuditStore obeys ISP and cannot mutate or delete documents.
type appendOnlyFake struct {
	docs []auditDoc
}

func (a *appendOnlyFake) insertOne(_ context.Context, doc any) error {
	a.docs = append(a.docs, doc.(auditDoc))
	return nil
}

func (a *appendOnlyFake) findOne(_ context.Context, filter any, sort bson.D, out any) (bool, error) {
	f := filter.(bson.D)
	tenant := f[0].Value.(string)
	requireHash := len(f) > 1 && f[1].Key == "hash"
	var matches []auditDoc
	for _, d := range a.docs {
		if d.TenantID != tenant {
			continue
		}
		if requireHash && d.Hash == "" {
			continue
		}
		matches = append(matches, d)
	}
	if len(matches) == 0 {
		return false, nil
	}
	slices.SortFunc(matches, func(x, y auditDoc) int {
		if len(sort) > 0 && sort[0].Value == -1 {
			return cmp.Compare(y.OrderID, x.OrderID)
		}
		return cmp.Compare(x.OrderID, y.OrderID)
	})
	*(out.(*auditDoc)) = matches[0]
	return true, nil
}

func (a *appendOnlyFake) find(_ context.Context, filter any, sort bson.D, limit int64, out any) error {
	f := filter.(bson.D)
	tenant := f[0].Value.(string)
	var after, before, action, actorID, entityType, entityID string
	for _, elem := range f {
		switch elem.Key {
		case "order_id":
			op := elem.Value.(bson.D)[0]
			switch op.Key {
			case "$gt":
				after = op.Value.(string)
			case "$lt":
				before = op.Value.(string)
			}
		case "action":
			action = elem.Value.(string)
		case "actor_id":
			actorID = elem.Value.(string)
		case "entity_type":
			entityType = elem.Value.(string)
		case "entity_id":
			entityID = elem.Value.(string)
		}
	}
	var matches []auditDoc
	for _, d := range a.docs {
		if d.TenantID != tenant {
			continue
		}
		if after != "" && d.OrderID <= after {
			continue
		}
		if before != "" && d.OrderID >= before {
			continue
		}
		if action != "" && d.Action != action {
			continue
		}
		if actorID != "" && d.ActorID != actorID {
			continue
		}
		if entityType != "" && d.EntityType != entityType {
			continue
		}
		if entityID != "" && d.EntityID != entityID {
			continue
		}
		matches = append(matches, d)
	}
	desc := len(sort) > 0 && sort[0].Value == -1
	slices.SortFunc(matches, func(x, y auditDoc) int {
		if desc {
			return cmp.Compare(y.OrderID, x.OrderID)
		}
		return cmp.Compare(x.OrderID, y.OrderID)
	})
	if limit > 0 && int64(len(matches)) > limit {
		matches = matches[:limit]
	}
	*(out.(*[]auditDoc)) = matches
	return nil
}

func sampleAuditEvent(t *testing.T) audit.Event {
	t.Helper()
	return audit.Event{
		ID:         uuid.New(),
		TenantID:   "t1",
		Actor:      audit.Actor{ID: "u1"},
		Action:     "CREATE",
		EntityType: "doc",
		EntityID:   "d1",
		CreatedAt:  time.Date(2026, 1, 1, 0, 0, 0, 123456000, time.UTC),
		PrevHash:   "p",
		Hash:       "h",
	}
}

func TestAuditIndexSpecsForkProtection(t *testing.T) {
	specs := auditIndexSpecs()
	if len(specs) != 3 {
		t.Fatalf("expected 3 audit indexes, got %d", len(specs))
	}
	if specs[0].Keys[0].Key != "tenant_id" || specs[0].Keys[1].Key != "order_id" {
		t.Fatalf("monotonic order index missing: %v", specs[0].Keys)
	}
	fork := specs[2]
	if !fork.Unique || len(fork.Keys) != 2 || fork.Keys[0].Key != "tenant_id" || fork.Keys[1].Key != "prev_hash" {
		t.Fatalf("partial unique fork-protection index invalid: %+v", fork)
	}
	if len(fork.PartialFilter) != 1 || fork.PartialFilter[0].Key != "hash" {
		t.Fatalf("fork-protection index must filter non-empty hash: %v", fork.PartialFilter)
	}
}

func TestAuditAppend(t *testing.T) {
	var got auditDoc
	f := &fakeColl{insert: func(doc any) error { got = doc.(auditDoc); return nil }}
	s := newAuditStore(f)
	ev := sampleAuditEvent(t)
	if err := s.Append(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if got.ID != ev.ID.String() || got.OrderID == "" || got.TenantID != "t1" || got.Hash != "h" || got.PrevHash != "p" ||
		got.ActorID != "u1" || got.CreatedAtUs != ev.CreatedAt.UnixMicro() {
		t.Fatalf("doc: %+v", got)
	}
	var round audit.Event
	if err := json.Unmarshal([]byte(got.Event), &round); err != nil || !round.CreatedAt.Equal(ev.CreatedAt) {
		t.Fatalf("envelope must round-trip with microsecond precision: %v %v", round.CreatedAt, err)
	}

	// Direct Append with pre-hashed event preserves sub-microsecond CreatedAt (no post-hash mutation).
	nanoTime := time.Date(2026, 1, 1, 0, 0, 0, 123456789, time.UTC)
	v1Ev := audit.Event{
		ID:         uuid.Must(uuid.NewV7()),
		TenantID:   "t1",
		Actor:      audit.Actor{ID: "u1"},
		Action:     "CREATE",
		EntityType: "doc",
		EntityID:   "d-nano",
		CreatedAt:  nanoTime,
	}
	v1Ev.Hash = audit.ComputeHash("", v1Ev)
	if err := s.Append(context.Background(), v1Ev); err != nil {
		t.Fatalf("append pre-hashed v1 event: %v", err)
	}
	var roundNano audit.Event
	if err := json.Unmarshal([]byte(got.Event), &roundNano); err != nil || !roundNano.CreatedAt.Equal(nanoTime) {
		t.Fatalf("pre-hashed event must not truncate CreatedAt: got=%v want=%v err=%v", roundNano.CreatedAt, nanoTime, err)
	}
	if v := audit.VerifyChain([]audit.Event{roundNano}, ""); !v.Valid {
		t.Fatalf("pre-hashed v1 nanosecond event must verify after round-trip: %+v", v)
	}

	// Direct Append with pre-hashed event missing ID or CreatedAt fails closed (never mutates post-hash).
	if err := s.Append(context.Background(), audit.Event{TenantID: "t1", Hash: "precomputed", CreatedAt: ev.CreatedAt}); !errors.Is(err, ErrInvalidHashedEvent) {
		t.Fatalf("pre-hashed event with nil ID must fail closed: %v", err)
	}
	if err := s.Append(context.Background(), audit.Event{ID: uuid.New(), TenantID: "t1", Hash: "precomputed"}); !errors.Is(err, ErrInvalidHashedEvent) {
		t.Fatalf("pre-hashed event with zero CreatedAt must fail closed: %v", err)
	}

	// Direct Append with uuid.Nil and zero CreatedAt populates UUIDv7 and UTC time, and trims TenantID.
	if err := s.Append(context.Background(), audit.Event{TenantID: " t2 ", Action: "PING"}); err != nil {
		t.Fatal(err)
	}
	if parsed, err := uuid.Parse(got.ID); err != nil || parsed.Version() != 7 {
		t.Fatalf("nil ID must be populated with UUIDv7: %q %v", got.ID, err)
	}
	if got.CreatedAtUs == 0 || got.TenantID != "t2" {
		t.Fatalf("zero CreatedAt and untrimmed TenantID must be normalized: %+v", got)
	}

	f.insert = func(any) error { return errBoom }
	if err := s.Append(context.Background(), ev); !errors.Is(err, errBoom) {
		t.Fatalf("insert err: %v", err)
	}
	bad := ev
	bad.AfterState = map[string]any{"x": make(chan int)}
	if err := s.Append(context.Background(), bad); err == nil {
		t.Fatal("unencodable event must fail")
	}
	if err := s.Append(canceledCtx(), ev); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}

func TestAuditSameMicrosecondOrderingAndInt64PrecisionPoC(t *testing.T) {
	// Uses pure appendOnlyFake to verify ISP seam + monotonic UUIDv7 order_id + UseNumber() round-trip.
	mem := &appendOnlyFake{}
	store := newAuditStore(mem)
	rec, err := audit.NewRecorder(store)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()

	sameInstant := time.Date(2026, 6, 1, 12, 0, 0, 123456000, time.UTC)
	const largeInt64 int64 = 9007199254740993 // 2^53 + 1: loses precision if decoded as float64

	ctx := context.Background()
	for i := range 20 {
		ev := audit.Event{
			ID:         uuid.New(), // Random UUIDv4 — previously reversed ~50% of same-us pairs!
			TenantID:   "abeta",
			Actor:      audit.Actor{ID: "u1"},
			Action:     "UPDATE",
			EntityType: "ledger",
			EntityID:   "entry",
			CreatedAt:  sameInstant,
			AfterState: map[string]any{"seq": i, "snowflake_id": largeInt64},
		}
		if err := rec.Record(ctx, ev); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}

	// Appending an unhashed event must not poison LastHash.
	tailBefore, err := store.LastHash(ctx, "abeta")
	if err != nil || tailBefore == "" {
		t.Fatalf("tailBefore: %q %v", tailBefore, err)
	}
	if err := store.Append(ctx, audit.Event{TenantID: "abeta", Action: "UNHASHED"}); err != nil {
		t.Fatal(err)
	}
	tailAfter, err := store.LastHash(ctx, "abeta")
	if err != nil || tailAfter != tailBefore {
		t.Fatalf("LastHash must ignore empty-hash rows: before=%q after=%q err=%v", tailBefore, tailAfter, err)
	}

	// Verify cursor pagination across the 20 hashed events + VerifyChainV2 exactness including int64 > 2^53.
	var collected []audit.Event
	cursor := ""
	for {
		page, next, err := store.ListByTenantAfter(ctx, " abeta ", cursor, 7)
		if err != nil {
			t.Fatalf("page: %v", err)
		}
		if len(page) == 0 {
			break
		}
		collected = append(collected, page...)
		cursor = next
	}
	if len(collected) != 21 {
		t.Fatalf("expected 21 events across pages, got %d", len(collected))
	}
	if v := audit.VerifyChainV2(collected[:20], ""); !v.Valid {
		t.Fatalf("same-microsecond UUIDv4 + int64>2^53 chain must verify: %+v", v)
	}
}

func TestAuditLastHash(t *testing.T) {
	f := &fakeColl{}
	s := newAuditStore(f)
	ctx := context.Background()
	if h, err := s.LastHash(ctx, "t"); h != "" || err != nil {
		t.Fatalf("empty chain: %q %v", h, err)
	}
	f.onFindOne = func(filter any, sort bson.D, out any) (bool, error) {
		fl := filter.(bson.D)
		if len(fl) != 2 || fl[0].Value != "t" || fl[1].Key != "hash" || sort[0].Key != "order_id" || sort[0].Value != -1 {
			t.Fatalf("tail query must trim tenant, filter hash>$gt:'', and sort by order_id:-1: %v %v", filter, sort)
		}
		out.(*auditDoc).Hash = "tail"
		return true, nil
	}
	if h, err := s.LastHash(ctx, " t "); h != "tail" || err != nil {
		t.Fatalf("tail: %q %v", h, err)
	}
	f.onFindOne = func(any, bson.D, any) (bool, error) { return false, errBoom }
	if _, err := s.LastHash(ctx, "t"); !errors.Is(err, errBoom) {
		t.Fatalf("err: %v", err)
	}
	if _, err := s.LastHash(canceledCtx(), "t"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}

func TestAuditListByTenant(t *testing.T) {
	ev := sampleAuditEvent(t)
	raw, _ := json.Marshal(ev)
	var seenLimit int64
	f := &fakeColl{onFind: func(_ any, sort bson.D, limit int64, out any) error {
		seenLimit = limit
		if sort[0].Key != "order_id" || sort[0].Value != 1 {
			t.Fatalf("list query must sort by order_id:1: %v", sort)
		}
		*(out.(*[]auditDoc)) = []auditDoc{{ID: ev.ID.String(), OrderID: "ord-1", Event: string(raw)}}
		return nil
	}}
	s := newAuditStore(f)
	got, err := s.ListByTenant(context.Background(), "t1", 7)
	if err != nil || len(got) != 1 || got[0].ID != ev.ID || seenLimit != 7 {
		t.Fatalf("list: %v %v limit=%d", got, err, seenLimit)
	}
	// limit<=0 and limit>DefaultAuditListLimit clamp to DefaultAuditListLimit.
	if _, err := s.ListByTenant(context.Background(), "t1", 0); err != nil || seenLimit != DefaultAuditListLimit {
		t.Fatalf("limit<=0 must clamp to DefaultAuditListLimit: err=%v limit=%d", err, seenLimit)
	}
	if _, err := s.ListByTenant(context.Background(), "t1", DefaultAuditListLimit+999); err != nil || seenLimit != DefaultAuditListLimit {
		t.Fatalf("excessive limit must clamp to DefaultAuditListLimit: err=%v limit=%d", err, seenLimit)
	}

	f.onFind = func(_ any, _ bson.D, _ int64, out any) error {
		*(out.(*[]auditDoc)) = []auditDoc{{ID: "x", Event: "{"}}
		return nil
	}
	if _, err := s.ListByTenant(context.Background(), "t1", 0); err == nil {
		t.Fatal("corrupt envelope must fail")
	}
	f.onFind = func(any, bson.D, int64, any) error { return errBoom }
	if _, err := s.ListByTenant(context.Background(), "t1", 0); !errors.Is(err, errBoom) {
		t.Fatalf("err: %v", err)
	}
	if _, err := s.ListByTenant(canceledCtx(), "t1", 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}

func TestAuditAppendWithRetry(t *testing.T) {
	ctx := context.Background()
	fixedTime := time.Date(2026, 6, 1, 12, 0, 0, 123456000, time.UTC)

	// Validation & canceled context before starting.
	sBase := newAuditStore(&fakeColl{})
	if _, err := sBase.AppendWithRetry(canceledCtx(), "t1", 3, func(string) (audit.Event, error) {
		return audit.Event{}, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := sBase.AppendWithRetry(ctx, "t1", 3, nil); !errors.Is(err, ErrNilBuildFunc) {
		t.Fatalf("expected ErrNilBuildFunc, got %v", err)
	}

	// Succeeds after 2 E11000 duplicate-key conflicts, reloading fresh tail hash + waiting jittered backoff.
	attempts := 0
	var seenPrevHashes []string
	f := &fakeColl{
		onFindOne: func(_ any, _ bson.D, out any) (bool, error) {
			if attempts == 0 {
				return false, nil
			}
			out.(*auditDoc).Hash = "hash-attempt-" + string(rune('0'+attempts))
			return true, nil
		},
		insert: func(_ any) error {
			attempts++
			if attempts < 3 {
				return dupKeyErr()
			}
			return nil
		},
	}
	s := newAuditStore(f)
	s.randInt64N = func(int64) int64 { return int64(time.Millisecond) } // exercises real timer backoff path
	stored, err := s.AppendWithRetry(ctx, "t1", 0, func(prevHash string) (audit.Event, error) {
		seenPrevHashes = append(seenPrevHashes, prevHash)
		return audit.Event{
			ID:        uuid.Must(uuid.NewV7()),
			TenantID:  "t1",
			Action:    "WRITE",
			CreatedAt: fixedTime,
			PrevHash:  prevHash,
			Hash:      "new-hash",
		}, nil
	})
	if err != nil {
		t.Fatalf("AppendWithRetry failed: %v", err)
	}
	if attempts != 3 || len(seenPrevHashes) != 3 || seenPrevHashes[0] != "" || seenPrevHashes[1] != "hash-attempt-1" || seenPrevHashes[2] != "hash-attempt-2" {
		t.Fatalf("expected reloaded tail hashes across retries, got attempts=%d prevs=%v", attempts, seenPrevHashes)
	}
	if stored.ID == uuid.Nil || !stored.CreatedAt.Equal(fixedTime) {
		t.Fatalf("returned pre-hashed event must preserve ID and CreatedAt: %+v", stored)
	}

	// TenantID mismatch (different tenant OR blank tenant for non-blank target) rejected fail-closed!
	for _, badTenant := range []string{"other-tenant", "", "   "} {
		if _, err := s.AppendWithRetry(ctx, "t1", 3, func(prev string) (audit.Event, error) {
			return audit.Event{ID: uuid.Must(uuid.NewV7()), TenantID: badTenant, CreatedAt: fixedTime, PrevHash: prev, Hash: "h"}, nil
		}); !errors.Is(err, ErrTenantMismatch) {
			t.Fatalf("badTenant %q: expected ErrTenantMismatch, got %v", badTenant, err)
		}
	}

	// Context canceled mid-retry loop (zero-delay backoff check) stops immediately.
	s.randInt64N = func(int64) int64 { return 0 }
	midCtx, cancelMid := context.WithCancel(ctx)
	midCalls := 0
	f.insert = func(_ any) error {
		midCalls++
		cancelMid()
		return dupKeyErr()
	}
	if _, err := s.AppendWithRetry(midCtx, "t1", 5, func(prev string) (audit.Event, error) {
		return audit.Event{ID: uuid.Must(uuid.NewV7()), TenantID: "t1", CreatedAt: fixedTime, PrevHash: prev, Hash: "h"}, nil
	}); !errors.Is(err, context.Canceled) || midCalls != 1 {
		t.Fatalf("mid-retry cancel (zero delay): err=%v calls=%d", err, midCalls)
	}

	// Context canceled DURING active backoff timer wait stops immediately without waiting full delay.
	s.randInt64N = func(n int64) int64 { return n - 1 }
	timerCtx, cancelTimer := context.WithCancel(ctx)
	f.insert = func(_ any) error {
		go func() {
			time.Sleep(time.Millisecond)
			cancelTimer()
		}()
		return dupKeyErr()
	}
	if _, err := s.AppendWithRetry(timerCtx, "t1", 5, func(prev string) (audit.Event, error) {
		return audit.Event{ID: uuid.Must(uuid.NewV7()), TenantID: "t1", CreatedAt: fixedTime, PrevHash: prev, Hash: "h"}, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel during backoff timer: expected context.Canceled, got %v", err)
	}

	// Exhausted E11000 retries wraps BOTH ErrAuditConflictExhausted and duplicate-key cause,
	// and maxAttempts > MaxAuditAppendAttempts is capped at MaxAuditAppendAttempts (32).
	s.randInt64N = func(int64) int64 { return 0 }
	exCalls := 0
	f.insert = func(_ any) error {
		exCalls++
		return dupKeyErr()
	}
	_, err = s.AppendWithRetry(ctx, "t1", 999, func(prev string) (audit.Event, error) {
		return audit.Event{ID: uuid.Must(uuid.NewV7()), TenantID: "t1", CreatedAt: fixedTime, PrevHash: prev, Hash: "h"}, nil
	})
	if !errors.Is(err, ErrAuditConflictExhausted) || !IsDuplicateKey(err) || exCalls != MaxAuditAppendAttempts {
		t.Fatalf("capped exhausted retries: err=%v calls=%d want=%d", err, exCalls, MaxAuditAppendAttempts)
	}

	// Non-duplicate insert error surfaces immediately without retry.
	nonDupCalls := 0
	f.insert = func(_ any) error {
		nonDupCalls++
		return errBoom
	}
	if _, err := s.AppendWithRetry(ctx, "t1", 5, func(prev string) (audit.Event, error) {
		return audit.Event{ID: uuid.Must(uuid.NewV7()), TenantID: "t1", CreatedAt: fixedTime, PrevHash: prev, Hash: "h"}, nil
	}); !errors.Is(err, errBoom) || nonDupCalls != 1 {
		t.Fatalf("non-dup err: err=%v calls=%d", err, nonDupCalls)
	}

	// buildFn error surfaces immediately.
	if _, err := s.AppendWithRetry(ctx, "t1", 5, func(string) (audit.Event, error) {
		return audit.Event{}, errBoom
	}); !errors.Is(err, errBoom) {
		t.Fatalf("buildFn err: %v", err)
	}

	// LastHash error surfaces immediately.
	f.onFindOne = func(any, bson.D, any) (bool, error) { return false, errBoom }
	if _, err := s.AppendWithRetry(ctx, "t1", 5, func(string) (audit.Event, error) {
		return audit.Event{}, nil
	}); !errors.Is(err, errBoom) {
		t.Fatalf("LastHash err: %v", err)
	}
}

func TestAuditOrderIDMonotonicUnderBackwardClockSkew(t *testing.T) {
	ctx := context.Background()
	mem := &appendOnlyFake{}
	store := newAuditStore(mem)

	// Simulate Replica A writing an event with a future-skewed UUIDv7 order_id,
	// then Replica B writing subsequent events whose local UUIDv7 clock lags behind!
	futureUUID := uuid.UUID{0x01, 0x99, 0x00, 0x00, 0x10, 0x00, 0x70, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	laggedUUID := uuid.UUID{0x01, 0x90, 0x00, 0x00, 0x00, 0x00, 0x70, 0x02, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02}

	callNum := 0
	store.newOrderID = func() uuid.UUID {
		callNum++
		if callNum == 1 {
			return futureUUID
		}
		return laggedUUID
	}

	for i := range 3 {
		_, err := store.AppendWithRetry(ctx, "skew-tenant", 5, func(prevHash string) (audit.Event, error) {
			ev := audit.Event{
				ID:         uuid.Must(uuid.NewV7()),
				TenantID:   "skew-tenant",
				Actor:      audit.Actor{ID: "u1"},
				Action:     "WRITE",
				EntityType: "doc",
				EntityID:   "d",
				AfterState: map[string]any{"seq": i},
				CreatedAt:  time.Date(2026, 6, 1, 12, 0, i, 0, time.UTC),
				PrevHash:   prevHash,
			}
			h, err := audit.ComputeHashV2(prevHash, ev)
			if err != nil {
				return audit.Event{}, err
			}
			ev.Hash = h
			return ev, nil
		})
		if err != nil {
			t.Fatalf("AppendWithRetry(%d) under clock skew failed: %v", i, err)
		}
	}

	// Verify strictly increasing order_ids in storage and valid VerifyChainV2 order!
	if mem.docs[0].OrderID >= mem.docs[1].OrderID || mem.docs[1].OrderID >= mem.docs[2].OrderID {
		t.Fatalf("order_ids must strictly increase under backward clock skew: %q, %q, %q",
			mem.docs[0].OrderID, mem.docs[1].OrderID, mem.docs[2].OrderID)
	}
	events, err := store.ListByTenant(ctx, "skew-tenant", 0)
	if err != nil || len(events) != 3 {
		t.Fatalf("ListByTenant: len=%d err=%v", len(events), err)
	}
	if v := audit.VerifyChainV2(events, ""); !v.Valid {
		t.Fatalf("chain written under backward clock skew must verify cleanly: %+v", v)
	}

	// Non-UUID and max-timestamp prevOrderID fallback cleanly produces a strictly greater order_id.
	if got := nextOrderID(laggedUUID, "ord-999"); got <= "ord-999" {
		t.Fatalf("non-UUID fallback must exceed prevOrderID: got %q", got)
	}
	maxMSUUID := uuid.UUID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0xff, 0x8f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}.String()
	if got := nextOrderID(laggedUUID, maxMSUUID); got <= maxMSUUID {
		t.Fatalf("max-ms UUID fallback must exceed prevOrderID: got %q", got)
	}
}

func TestAuditListFiltered(t *testing.T) {
	ctx := context.Background()
	mem := &appendOnlyFake{}
	store := newAuditStore(mem)

	// Validation: canceled ctx & blank tenant fail closed.
	if _, err := store.ListFiltered(canceledCtx(), AuditFilter{TenantID: "t1"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx: %v", err)
	}
	if _, err := store.ListFiltered(ctx, AuditFilter{TenantID: "   "}); !errors.Is(err, ErrEmptyTenantID) {
		t.Fatalf("blank tenant: %v", err)
	}

	// Seed 4 events across two tenants with distinct actions/actors/entities.
	seed := []audit.Event{
		{ID: uuid.Must(uuid.NewV7()), TenantID: "t1", Actor: audit.Actor{ID: "u1"}, Action: "CREATE", EntityType: "order", EntityID: "o1"},
		{ID: uuid.Must(uuid.NewV7()), TenantID: "t1", Actor: audit.Actor{ID: "u2"}, Action: "UPDATE", EntityType: "order", EntityID: "o1"},
		{ID: uuid.Must(uuid.NewV7()), TenantID: "t2", Actor: audit.Actor{ID: "u1"}, Action: "CREATE", EntityType: "order", EntityID: "o1"},
		{ID: uuid.Must(uuid.NewV7()), TenantID: "t1", Actor: audit.Actor{ID: "u1"}, Action: "UPDATE", EntityType: "invoice", EntityID: "inv1"},
		{ID: uuid.Must(uuid.NewV7()), TenantID: "t1", Actor: audit.Actor{ID: "u1"}, Action: "CREATE", EntityType: "order", EntityID: "o2"},
	}
	for _, ev := range seed {
		if err := store.Append(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	// Default reverse-chronological listing for tenant t1 returns 4 newest-first events (excluding t2).
	got, err := store.ListFiltered(ctx, AuditFilter{TenantID: " t1 "})
	if err != nil || len(got) != 4 {
		t.Fatalf("expected 4 t1 events, got len=%d err=%v", len(got), err)
	}
	if got[0].ID != seed[4].ID || got[1].ID != seed[3].ID || got[2].ID != seed[1].ID || got[3].ID != seed[0].ID {
		t.Fatalf("ListFiltered must return newest-first order: got %v", []uuid.UUID{got[0].ID, got[1].ID, got[2].ID, got[3].ID})
	}

	// Combined filter on Action, ActorID, EntityType, EntityID, and BeforeOrderID cursor.
	filtered, err := store.ListFiltered(ctx, AuditFilter{
		TenantID:      "t1",
		Action:        " CREATE ",
		ActorID:       " u1 ",
		EntityType:    " order ",
		EntityID:      " o1 ",
		BeforeOrderID: mem.docs[4].OrderID,
		Limit:         10,
	})
	if err != nil || len(filtered) != 1 || filtered[0].ID != seed[0].ID {
		t.Fatalf("combined filter: len=%d err=%v", len(filtered), err)
	}

	// Keyset pagination newest-first with BeforeOrderID ($lt) & limit clamping (default 50, max 500).
	var seenLimit int64
	var seenSort bson.D
	var seenFilter bson.D
	f := &fakeColl{onFind: func(filter any, sort bson.D, limit int64, out any) error {
		seenFilter = filter.(bson.D)
		seenSort = sort
		seenLimit = limit
		*(out.(*[]auditDoc)) = nil
		return nil
	}}
	sFake := newAuditStore(f)
	if _, err := sFake.ListFiltered(ctx, AuditFilter{TenantID: "t1", BeforeOrderID: "ord-5", Limit: 0}); err != nil {
		t.Fatal(err)
	}
	if seenLimit != DefaultAuditFilterLimit || seenSort[0].Key != "order_id" || seenSort[0].Value != -1 {
		t.Fatalf("default limit/sort: limit=%d sort=%+v", seenLimit, seenSort)
	}
	if len(seenFilter) != 2 || seenFilter[1].Key != "order_id" || seenFilter[1].Value.(bson.D)[0].Key != "$lt" {
		t.Fatalf("BeforeOrderID must build $lt filter: %+v", seenFilter)
	}
	if _, err := sFake.ListFiltered(ctx, AuditFilter{TenantID: "t1", Limit: MaxAuditFilterLimit + 250}); err != nil || seenLimit != MaxAuditFilterLimit {
		t.Fatalf("excessive limit must clamp to %d, got %d err=%v", MaxAuditFilterLimit, seenLimit, err)
	}
	if _, err := sFake.ListFiltered(ctx, AuditFilter{TenantID: "t1", Limit: 25}); err != nil || seenLimit != 25 {
		t.Fatalf("in-range limit must pass through, got %d err=%v", seenLimit, err)
	}

	// Decode and query error propagation.
	f.onFind = func(_ any, _ bson.D, _ int64, out any) error {
		*(out.(*[]auditDoc)) = []auditDoc{{ID: "bad", Event: "{"}}
		return nil
	}
	if _, err := sFake.ListFiltered(ctx, AuditFilter{TenantID: "t1"}); err == nil {
		t.Fatal("corrupt event must fail")
	}
	f.onFind = func(any, bson.D, int64, any) error { return errBoom }
	if _, err := sFake.ListFiltered(ctx, AuditFilter{TenantID: "t1"}); !errors.Is(err, errBoom) {
		t.Fatalf("find error: %v", err)
	}
}
