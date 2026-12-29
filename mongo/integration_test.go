//go:build integration

package mongo

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/abeta-dev/go-app-kit/notifications"
	"github.com/abeta-dev/go-app-kit/outbox"
	"github.com/abeta-dev/go-libs/featureflag"
	"github.com/abeta-dev/go-libs/idempotency"
	"github.com/abeta-dev/go-libs/revocation"
	"github.com/abeta-dev/go-libs/runtimesettings"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// testDB connects to MONGO_TEST_URL (for example mongodb://127.0.0.1:27017) and returns an
// isolated database that is dropped on cleanup. When REQUIRE_INTEGRATION=1 is set, missing
// MONGO_TEST_URL or an unreachable MongoDB fails the test loudly instead of skipping.
func testDB(t *testing.T) *mdb.Database {
	t.Helper()
	requireIntegration := os.Getenv("REQUIRE_INTEGRATION") == "1"
	uri := os.Getenv("MONGO_TEST_URL")
	if uri == "" {
		if requireIntegration {
			t.Fatal("REQUIRE_INTEGRATION=1 but MONGO_TEST_URL is not set")
		}
		t.Skip("MONGO_TEST_URL not set; skipping MongoDB integration test")
	}
	client, err := mdb.Connect(options.Client().ApplyURI(uri).SetServerSelectionTimeout(5 * time.Second))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	db := client.Database("gak_it_" + uuid.NewString()[:8])
	t.Cleanup(func() {
		_ = db.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	if err := client.Ping(context.Background(), nil); err != nil {
		if requireIntegration {
			t.Fatalf("REQUIRE_INTEGRATION=1 but MongoDB is unreachable: %v", err)
		}
		t.Skipf("MongoDB unreachable: %v", err)
	}
	return db
}

func TestIntegrationLeaseMultiReplica(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	coll := db.Collection(DefaultLeaseCollection)
	if err := EnsureLeaseIndexes(ctx, coll); err != nil {
		t.Fatal(err)
	}
	a, err := NewLeaseStore(coll)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewLeaseStore(coll)

	// Exactly one of many contenders wins a fresh lease.
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		node := "node-a"
		store := a
		if i%2 == 1 {
			node, store = "node-b", b
		}
		go func() {
			defer wg.Done()
			_, err := store.TryAcquire(ctx, "sla-watcher", node, time.Now(), time.Minute)
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
		}()
	}
	wg.Wait()
	// The same node may legitimately re-acquire (renew semantics); what matters is a single stored holder.
	var held struct {
		NodeID string `bson:"node_id"`
	}
	if err := coll.FindOne(ctx, bson.D{{Key: "_id", Value: "sla-watcher"}}).Decode(&held); err != nil || held.NodeID == "" {
		t.Fatalf("lease document missing: %v", err)
	}
	other, otherNode := b, "node-b"
	if held.NodeID == "node-b" {
		other, otherNode = a, "node-a"
	}
	if ok, err := other.TryAcquire(ctx, "sla-watcher", otherNode, time.Now(), time.Minute); err != nil || ok {
		t.Fatalf("second replica must not steal a live lease: %v %v", ok, err)
	}

	holder, holderNode := a, "node-a"
	if held.NodeID == "node-b" {
		holder, holderNode = b, "node-b"
	}
	if ok, err := holder.Renew(ctx, "sla-watcher", holderNode, time.Minute); err != nil || !ok {
		t.Fatalf("holder renew: %v %v", ok, err)
	}
	if ok, err := other.Renew(ctx, "sla-watcher", otherNode, time.Minute); err != nil || ok {
		t.Fatalf("non-holder renew must fail: %v %v", ok, err)
	}
	if err := other.Release(ctx, "sla-watcher", otherNode); err != nil {
		t.Fatal(err)
	}
	if ok, _ := other.TryAcquire(ctx, "sla-watcher", otherNode, time.Now(), time.Minute); ok {
		t.Fatal("non-holder release must not free the lease")
	}
	if err := holder.Release(ctx, "sla-watcher", holderNode); err != nil {
		t.Fatal(err)
	}
	if ok, err := other.TryAcquire(ctx, "sla-watcher", otherNode, time.Now(), time.Minute); err != nil || !ok {
		t.Fatalf("released lease must be acquirable: %v %v", ok, err)
	}

	// Expired leases are taken over; expired leases cannot be renewed.
	if ok, err := holder.TryAcquire(ctx, "vault-purge", holderNode, time.Now().Add(-time.Hour), time.Minute); err != nil || !ok {
		t.Fatal("seed expired lease", err)
	}
	if ok, err := other.Renew(ctx, "vault-purge", holderNode, time.Minute); err != nil || ok {
		t.Fatalf("expired lease cannot be renewed: %v %v", ok, err)
	}
	if ok, err := other.TryAcquire(ctx, "vault-purge", otherNode, time.Now(), time.Minute); err != nil || !ok {
		t.Fatalf("expired lease must be taken over: %v %v", ok, err)
	}
	// Server-time zero-now TryAcquire path works end-to-end against real MongoDB $$NOW.
	if ok, err := holder.TryAcquire(ctx, "server-clock-job", holderNode, time.Time{}, time.Minute); err != nil || !ok {
		t.Fatalf("server-time fresh acquire: %v %v", ok, err)
	}
	if ok, err := other.TryAcquire(ctx, "server-clock-job", otherNode, time.Time{}, time.Minute); err != nil || ok {
		t.Fatalf("server-time held lease must block second node: %v %v", ok, err)
	}
}

func TestIntegrationOutboxLifecycle(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	coll := db.Collection(DefaultOutboxCollection)
	if err := EnsureOutboxIndexes(ctx, coll); err != nil {
		t.Fatal(err)
	}
	s, err := NewOutboxStore(coll, WithOutboxLeaseDuration(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}

	for i := range 3 {
		ev, _ := outbox.NewEvent("order", "o"+string(rune('1'+i)), "created", map[string]int{"n": i})
		if err := s.Enqueue(ctx, *ev); err != nil {
			t.Fatal(err)
		}
	}
	batch, err := s.FetchPendingBatch(ctx, 2)
	if err != nil || len(batch) != 2 {
		t.Fatalf("batch: %d %v", len(batch), err)
	}
	if batch[0].AggregateID != "o1" || batch[0].LeaseToken == nil || batch[0].Status != outbox.StatusProcessing {
		t.Fatalf("oldest first + leased: %+v", batch[0])
	}
	// A concurrent relay must not receive leased events.
	rest, err := s.FetchPendingBatch(ctx, 10)
	if err != nil || len(rest) != 1 || rest[0].AggregateID != "o3" {
		t.Fatalf("remaining: %v %v", rest, err)
	}

	if err := s.MarkPublished(ctx, batch[0].ID, uuid.New()); !errors.Is(err, outbox.ErrLeaseExpired) {
		t.Fatalf("wrong token must be fenced: %v", err)
	}
	if err := s.MarkPublished(ctx, batch[0].ID, *batch[0].LeaseToken); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkFailed(ctx, batch[1].ID, "transient", time.Now().Add(-time.Second), false, *batch[1].LeaseToken); err != nil {
		t.Fatal(err)
	}
	if err := s.Reschedule(ctx, rest[0].ID, time.Now().Add(-time.Second), "deferred", *rest[0].LeaseToken); err != nil {
		t.Fatal(err)
	}
	retry, err := s.FetchPendingBatch(ctx, 10)
	if err != nil || len(retry) != 2 {
		t.Fatalf("retryable events: %v %v", retry, err)
	}
	for _, e := range retry {
		if e.ID == batch[1].ID && (e.RetryCount != 1 || e.LastError != "transient") {
			t.Fatalf("MarkFailed must count a retry: %+v", e)
		}
		if e.ID == rest[0].ID && (e.RetryCount != 0 || e.LastError != "deferred") {
			t.Fatalf("Reschedule must not consume a retry: %+v", e)
		}
	}
	if err := s.MarkFailed(ctx, retry[0].ID, "fatal", time.Now(), true); err != nil {
		t.Fatal(err)
	}
	var dead outboxDoc
	if err := coll.FindOne(ctx, bson.D{{Key: "_id", Value: retry[0].ID.String()}}).Decode(&dead); err != nil || dead.Status != string(outbox.StatusDeadLetter) {
		t.Fatalf("dead letter: %+v %v", dead, err)
	}
	// Terminal events (PUBLISHED / DEAD_LETTER) cannot be resurrected by unfenced transitions.
	if err := s.MarkFailed(ctx, batch[0].ID, "stale", time.Now(), false); !errors.Is(err, outbox.ErrLeaseExpired) {
		t.Fatalf("unfenced MarkFailed must not resurrect PUBLISHED event: %v", err)
	}
	if err := s.Reschedule(ctx, retry[0].ID, time.Now(), "stale"); !errors.Is(err, outbox.ErrLeaseExpired) {
		t.Fatalf("unfenced Reschedule must not resurrect DEAD_LETTER event: %v", err)
	}

	// An expired lease makes the event claimable again.
	short, _ := NewOutboxStore(coll, WithOutboxClock(func() time.Time { return time.Now().Add(time.Hour) }))
	again, err := short.FetchPendingBatch(ctx, 10)
	if err != nil || len(again) != 1 {
		t.Fatalf("expired lease reclaim: %v %v", again, err)
	}
}

func TestIntegrationOutboxDedupe(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	coll := db.Collection(DefaultOutboxCollection)
	if err := EnsureOutboxIndexes(ctx, coll); err != nil {
		t.Fatal(err)
	}
	s, _ := NewOutboxStore(coll)

	mk := func(payload string) outbox.Event {
		ev, _ := outbox.NewEvent("vault", "v1", "purge", payload)
		ev.DedupeKey = "vault-v1-purge"
		return *ev
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Enqueue(ctx, mk(string(rune('a'+i)))); err != nil {
				t.Errorf("enqueue: %v", err)
			}
		}()
	}
	wg.Wait()
	n, err := coll.CountDocuments(ctx, bson.D{{Key: "dedupe_key", Value: "vault-v1-purge"}})
	if err != nil || n != 1 {
		t.Fatalf("pending events with one dedupe key must coalesce to a single row: %d %v", n, err)
	}

	// Lease the row, enqueue a newer PENDING one, then fail the first: the dedupe key
	// is cleared instead of livelocking on the unique index.
	first, err := s.FetchPendingBatch(ctx, 1)
	if err != nil || len(first) != 1 {
		t.Fatalf("lease: %v %v", first, err)
	}
	if err := s.Enqueue(ctx, mk("newer")); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkFailed(ctx, first[0].ID, "retry", time.Now(), false, *first[0].LeaseToken); err != nil {
		t.Fatalf("retry write must survive the dedupe collision: %v", err)
	}
	var back outboxDoc
	if err := coll.FindOne(ctx, bson.D{{Key: "_id", Value: first[0].ID.String()}}).Decode(&back); err != nil || back.DedupeKey != "" || back.Status != string(outbox.StatusPending) {
		t.Fatalf("collision must clear dedupe_key: %+v %v", back, err)
	}
	if err := s.Enqueue(ctx, outbox.Event{ID: first[0].ID}); err == nil {
		t.Fatal("duplicate _id must be rejected")
	}

	// Atomic bounded array-append coalescing ($push + $each + $slice) under concurrency.
	initialDue := time.Now().UTC().Add(30 * time.Second).Truncate(time.Millisecond)
	var wgBurst sync.WaitGroup
	for i := range 10 {
		wgBurst.Add(1)
		go func(idx int) {
			defer wgBurst.Done()
			ev := outbox.Event{
				AggregateType: "user",
				AggregateID:   "u-burst",
				EventType:     "notify.batch",
				DedupeKey:     "notify-burst-u1",
				Payload:       []byte(`{"latest":true}`),
				ScheduledAt:   initialDue.Add(time.Duration(idx) * time.Second),
				NextRetryAt:   initialDue.Add(time.Duration(idx) * time.Second),
			}
			if err := s.EnqueueCoalesceAppend(ctx, ev, CoalesceAppendOptions{
				Field:               "items",
				Value:               bson.D{{Key: "seq", Value: idx}},
				MaxItems:            4,
				KeepInitialSchedule: true,
			}); err != nil {
				t.Errorf("EnqueueCoalesceAppend(%d): %v", idx, err)
			}
		}(i)
	}
	wgBurst.Wait()
	var burstIDDoc struct {
		ID string `bson:"_id"`
	}
	if err := coll.FindOne(ctx, bson.D{{Key: "dedupe_key", Value: "notify-burst-u1"}}).Decode(&burstIDDoc); err != nil {
		t.Fatalf("find burst doc id: %v", err)
	}
	burstUUID, err := uuid.Parse(burstIDDoc.ID)
	if err != nil {
		t.Fatalf("parse burst doc id: %v", err)
	}
	var burstItems []struct {
		Seq int `bson:"seq"`
	}
	foundItems, err := s.GetCoalescedItems(ctx, burstUUID, "items", &burstItems)
	if err != nil || !foundItems || len(burstItems) != 4 {
		t.Fatalf("GetCoalescedItems must decode 4 $slice-retained items: found=%v len=%d err=%v", foundItems, len(burstItems), err)
	}
	// Future-only pending events must NOT be reported as due by OldestDuePendingAt.
	if _, dueFuture, err := s.OldestDuePendingAt(ctx, time.Time{}); err != nil || dueFuture {
		t.Fatalf("future-scheduled event must not appear due: due=%v err=%v", dueFuture, err)
	}

	// OldestDuePendingAt and CancelPendingBy* against live MongoDB.
	duePast := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Millisecond)
	if err := s.Enqueue(ctx, outbox.Event{
		AggregateType: "subject",
		AggregateID:   "s-erasure",
		EventType:     "email",
		DedupeKey:     "cancel-dedupe-1",
		ScheduledAt:   duePast,
		NextRetryAt:   duePast,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Enqueue(ctx, outbox.Event{
		AggregateType: "subject",
		AggregateID:   "s-erasure",
		EventType:     "sms",
		ScheduledAt:   duePast.Add(time.Minute),
		NextRetryAt:   duePast.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	oldest, ok, err := s.OldestDuePendingAt(ctx, time.Time{})
	if err != nil || !ok || !oldest.Equal(duePast) {
		t.Fatalf("OldestDuePendingAt: got (%v, %v, %v), want %v", oldest, ok, err, duePast)
	}
	if n, err := s.CancelPendingByDedupeKey(ctx, "cancel-dedupe-1"); err != nil || n != 1 {
		t.Fatalf("CancelPendingByDedupeKey: n=%d err=%v", n, err)
	}
	if n, err := s.CancelPendingBySubject(ctx, "subject", "s-erasure"); err != nil || n != 1 {
		t.Fatalf("CancelPendingBySubject: n=%d err=%v", n, err)
	}
	if n, err := s.CancelPendingByFilter(ctx, bson.D{{Key: "dedupe_key", Value: "notify-burst-u1"}}); err != nil || n != 1 {
		t.Fatalf("CancelPendingByFilter: n=%d err=%v", n, err)
	}
}

func TestIntegrationAuditChain(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	coll := db.Collection(DefaultAuditCollection)
	if err := EnsureAuditIndexes(ctx, coll); err != nil {
		t.Fatal(err)
	}
	store, err := NewAuditStore(coll)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := store.LastHash(ctx, "tenant"); err != nil || h != "" {
		t.Fatalf("empty tail: %q %v", h, err)
	}
	rec, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV2))
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	sameInstant := time.Now().UTC().Truncate(time.Microsecond)
	const largeInt64 int64 = 9007199254740993
	for i := range 5 {
		ev := audit.Event{
			TenantID: "tenant", Actor: audit.Actor{ID: "u"}, Action: "UPDATE", EntityType: "doc", EntityID: "d",
			AfterState: map[string]any{"i": i, "big_id": largeInt64, "nested": map[string]any{"ok": true}},
			CreatedAt:  sameInstant,
		}
		if err := rec.Record(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	tail, err := store.LastHash(ctx, "tenant")
	if err != nil || tail == "" {
		t.Fatalf("tail: %q %v", tail, err)
	}
	events, err := store.ListByTenant(ctx, "tenant", 0)
	if err != nil || len(events) != 5 {
		t.Fatalf("list: %d %v", len(events), err)
	}
	if v := audit.VerifyChainV2(events, ""); !v.Valid {
		t.Fatalf("same-microsecond chain read back from MongoDB must verify: %+v", v)
	}
	// Cursor pagination traverses the chain deterministically.
	p1, cur, err := store.ListByTenantAfter(ctx, "tenant", "", 2)
	if err != nil || len(p1) != 2 || cur == "" {
		t.Fatalf("page 1: %d cur=%q err=%v", len(p1), cur, err)
	}
	p2, _, err := store.ListByTenantAfter(ctx, "tenant", cur, 10)
	if err != nil || len(p2) != 3 {
		t.Fatalf("page 2: %d err=%v", len(p2), err)
	}
	// Multi-replica fork attempt reusing an existing (tenant_id, prev_hash) must fail fast on unique index.
	forkEv := audit.Event{
		ID: uuid.Must(uuid.NewV7()), TenantID: "tenant", Actor: audit.Actor{ID: "u2"}, Action: "FORK",
		EntityType: "doc", EntityID: "d", CreatedAt: time.Now().UTC(),
		PrevHash: events[0].PrevHash, Hash: "forged-fork-hash",
	}
	if err := store.Append(ctx, forkEv); err == nil || !IsDuplicateKey(err) {
		t.Fatalf("partial unique (tenant_id, prev_hash) index must reject concurrent chain fork with E11000, got %v", err)
	}
	if limited, err := store.ListByTenant(ctx, "tenant", 2); err != nil || len(limited) != 2 {
		t.Fatalf("limit: %d %v", len(limited), err)
	}
	other, _ := store.ListByTenant(ctx, "someone-else", 0)
	if len(other) != 0 {
		t.Fatal("tenants are isolated")
	}
	// A fresh recorder resumes the chain from the persisted tail.
	rec2, _ := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV2))
	defer rec2.Close()
	if err := rec2.Record(ctx, audit.Event{TenantID: "tenant", Actor: audit.Actor{ID: "u"}, Action: "X", EntityType: "doc", EntityID: "d"}); err != nil {
		t.Fatal(err)
	}
	events, _ = store.ListByTenant(ctx, "tenant", 0)
	if v := audit.VerifyChainV2(events, ""); !v.Valid || len(events) != 6 {
		t.Fatalf("cold-start chain: %+v", v)
	}

	// Concurrent multi-replica AppendWithRetry resolves (tenant_id, prev_hash) E11000 races cleanly.
	var wgAudit sync.WaitGroup
	for i := range 8 {
		wgAudit.Add(1)
		go func(idx int) {
			defer wgAudit.Done()
			_, err := store.AppendWithRetry(ctx, "tenant-concurrent", 24, func(prevHash string) (audit.Event, error) {
				ev := audit.Event{
					ID:         uuid.Must(uuid.NewV7()),
					TenantID:   "tenant-concurrent",
					Actor:      audit.Actor{ID: "worker"},
					Action:     "CONCURRENT_WRITE",
					EntityType: "doc",
					EntityID:   "d",
					AfterState: map[string]any{"idx": idx},
					CreatedAt:  time.Now().UTC().Truncate(time.Microsecond),
					PrevHash:   prevHash,
				}
				hash, hashErr := audit.ComputeHashV2(prevHash, ev)
				if hashErr != nil {
					return audit.Event{}, hashErr
				}
				ev.Hash = hash
				return ev, nil
			})
			if err != nil {
				t.Errorf("AppendWithRetry(%d): %v", idx, err)
			}
		}(i)
	}
	wgAudit.Wait()
	concEvents, err := store.ListByTenant(ctx, "tenant-concurrent", 0)
	if err != nil || len(concEvents) != 8 {
		t.Fatalf("concurrent audit events: len=%d err=%v", len(concEvents), err)
	}
	if v := audit.VerifyChainV2(concEvents, ""); !v.Valid {
		t.Fatalf("concurrent AppendWithRetry chain must verify: %+v", v)
	}

	// Reverse-chronological filtered listing with returned nextBeforeOrderID keyset cursor.
	revAll, revCur, err := store.ListFiltered(ctx, AuditFilter{TenantID: "tenant", Action: "UPDATE", ActorID: "u", EntityType: "doc", EntityID: "d", Limit: 10})
	if err != nil || len(revAll) != 5 || revCur == "" {
		t.Fatalf("ListFiltered newest-first: len=%d cur=%q err=%v", len(revAll), revCur, err)
	}
	if revAll[0].ID != events[4].ID || revAll[4].ID != events[0].ID {
		t.Fatalf("ListFiltered must reverse chain order: first=%v last=%v", revAll[0].ID, revAll[4].ID)
	}
	firstPage, nextBefore, err := store.ListFiltered(ctx, AuditFilter{TenantID: "tenant", Action: "UPDATE", Limit: 3})
	if err != nil || len(firstPage) != 3 || nextBefore == "" || firstPage[0].ID != events[4].ID || firstPage[2].ID != events[2].ID {
		t.Fatalf("ListFiltered page 1: len=%d cur=%q err=%v", len(firstPage), nextBefore, err)
	}
	olderPage, _, err := store.ListFiltered(ctx, AuditFilter{TenantID: "tenant", BeforeOrderID: nextBefore, Limit: 10})
	if err != nil || len(olderPage) != 2 || olderPage[0].ID != events[1].ID || olderPage[1].ID != events[0].ID {
		t.Fatalf("ListFiltered BeforeOrderID page: len=%d err=%v", len(olderPage), err)
	}

	// Time-range (From/To) and safe literal case-insensitive Query search against live MongoDB.
	metaEv := audit.Event{
		TenantID:   "tenant-search",
		Actor:      audit.Actor{ID: "ops-admin"},
		Action:     "INVOICE_EXPORT",
		EntityType: "report",
		EntityID:   "file.*+?()[]-01",
		CreatedAt:  sameInstant.Add(5 * time.Minute),
	}
	if err := store.Append(ctx, metaEv); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(ctx, audit.Event{
		TenantID:   "tenant-search",
		Actor:      audit.Actor{ID: "billing-bot"},
		Action:     "LEDGER_SYNC",
		EntityType: "ledger",
		EntityID:   "L-100",
		CreatedAt:  sameInstant.Add(15 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	qMatched, _, err := store.ListFiltered(ctx, AuditFilter{
		TenantID: "tenant-search",
		From:     sameInstant.Add(4 * time.Minute),
		To:       sameInstant.Add(10 * time.Minute),
		Query:    ".*+?()[]",
	})
	if err != nil || len(qMatched) != 1 || qMatched[0].Action != "INVOICE_EXPORT" {
		t.Fatalf("live MongoDB ListFiltered From/To/Query: len=%d err=%v", len(qMatched), err)
	}
	ciMatched, _, err := store.ListFiltered(ctx, AuditFilter{
		TenantID: "tenant-search",
		Query:    "billing-BOT",
	})
	if err != nil || len(ciMatched) != 1 || ciMatched[0].EntityID != "L-100" {
		t.Fatalf("live MongoDB case-insensitive Query: len=%d err=%v", len(ciMatched), err)
	}
}

func TestIntegrationFeatureFlags(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	if err := EnsureFeatureFlagIndexes(ctx, db.Collection(DefaultOverrideCollection)); err != nil {
		t.Fatal(err)
	}
	store, err := NewFeatureFlagStore(db.Collection(DefaultFlagCollection), db.Collection(DefaultOverrideCollection))
	if err != nil {
		t.Fatal(err)
	}
	reg := featureflag.NewRegistry(store)
	if err := reg.UpsertFlag(ctx, featureflag.Flag{Key: "beta", Enabled: true, RolloutPct: 100}); err != nil {
		t.Fatal(err)
	}
	if err := reg.UpsertFlag(ctx, featureflag.Flag{Key: "beta", Enabled: true, RolloutPct: 100, Description: "updated"}); err != nil {
		t.Fatal(err)
	}
	if !reg.IsEnabled(ctx, "t1", "beta") {
		t.Fatal("globally enabled flag must be on")
	}
	if err := reg.SetTenantOverride(ctx, featureflag.Override{TenantID: "t1", FlagKey: "beta", Enabled: false, Reason: "optout"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.SetTenantOverride(ctx, featureflag.Override{TenantID: "t1", FlagKey: "beta", Enabled: false, Reason: "still"}); err != nil {
		t.Fatal(err)
	}
	if reg.IsEnabled(ctx, "t1", "beta") {
		t.Fatal("tenant override must win")
	}
	flags, err := store.LoadFlags(ctx)
	if err != nil || len(flags) != 1 || flags[0].Description != "updated" {
		t.Fatalf("flags: %+v %v", flags, err)
	}
	ovs, err := store.LoadOverrides(ctx, "t1")
	if err != nil || len(ovs) != 1 || ovs[0].Reason != "still" {
		t.Fatalf("overrides: %+v %v", ovs, err)
	}
	if err := reg.DeleteTenantOverride(ctx, "t1", "beta"); err != nil {
		t.Fatal(err)
	}
	reg.Invalidate()
	if !reg.IsEnabled(ctx, "t1", "beta") {
		t.Fatal("deleting the override restores the global value")
	}
}

func TestIntegrationIdempotency(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	coll := db.Collection(DefaultIdempotencyCollection)
	if err := EnsureIdempotencyIndexes(ctx, coll); err != nil {
		t.Fatal(err)
	}
	s, err := NewIdempotencyStore(coll, WithIdempotencyLockTTL(time.Hour), WithIdempotencyResponseTTL(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	var owners atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			exists, _, err := s.Lock(ctx, "req-1")
			if err != nil {
				t.Errorf("lock: %v", err)
			}
			if !exists {
				owners.Add(1)
			}
		}()
	}
	wg.Wait()
	if owners.Load() != 1 {
		t.Fatalf("exactly one caller must own the key, got %d", owners.Load())
	}
	if exists, rec, _ := s.Lock(ctx, "req-1"); !exists || rec.Status != idempotency.StatusInProgress {
		t.Fatalf("in-progress replay: %v %+v", exists, rec)
	}
	resp := idempotency.Response{
		StatusCode: 201,
		Headers:    map[string][]string{"X-A": {"1", "2"}, "$X-Trace": {"safe-dollar-header"}},
		Body:       []byte("created"),
	}
	if err := s.Save(ctx, "req-1", resp); err != nil {
		t.Fatal(err)
	}
	// Fenced Save must refuse to overwrite an already-COMPLETED record.
	if err := s.Save(ctx, "req-1", idempotency.Response{StatusCode: 500}); !errors.Is(err, ErrIdempotencyLockLost) {
		t.Fatalf("Save must not overwrite COMPLETED record: %v", err)
	}
	exists, rec, err := s.Lock(ctx, "req-1")
	if err != nil || !exists || rec.Status != idempotency.StatusCompleted || rec.Response.StatusCode != 201 ||
		string(rec.Response.Body) != "created" || len(rec.Response.Headers["X-A"]) != 2 ||
		len(rec.Response.Headers["$X-Trace"]) != 1 {
		t.Fatalf("completed replay: %v %+v %v", exists, rec, err)
	}
	if err := s.Unlock(ctx, "req-1"); err != nil {
		t.Fatal(err)
	}
	if exists, _, _ := s.Lock(ctx, "req-1"); !exists {
		t.Fatal("Unlock must not remove COMPLETED records")
	}
	if err := s.Delete(ctx, "req-1"); err != nil {
		t.Fatal(err)
	}
	// Fenced Save must refuse to resurrect a deleted record.
	if err := s.Save(ctx, "req-1", resp); !errors.Is(err, ErrIdempotencyLockLost) {
		t.Fatalf("Save must not resurrect deleted record: %v", err)
	}

	// Failure path: Unlock frees an in-progress key for retry.
	if exists, _, _ := s.Lock(ctx, "req-2"); exists {
		t.Fatal("fresh key")
	}
	if err := s.Unlock(ctx, "req-2"); err != nil {
		t.Fatal(err)
	}
	if exists, _, _ := s.Lock(ctx, "req-2"); exists {
		t.Fatal("unlocked key must be lockable again")
	}

	// Expired lock and expired completed response are taken over.
	past := time.Now().Add(-time.Minute)
	if _, err := coll.InsertOne(ctx, idempotencyDoc{Key: "stale-lock", Status: "IN_PROGRESS", UpdatedAt: past, ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if exists, rec, err := s.Lock(ctx, "stale-lock"); err != nil || exists || rec != nil {
		t.Fatalf("expired lock takeover: %v %v %v", exists, rec, err)
	}
	if _, err := coll.InsertOne(ctx, idempotencyDoc{Key: "stale-resp", Status: "COMPLETED", Response: &responseDoc{StatusCode: 200}, UpdatedAt: past, ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if exists, _, err := s.Lock(ctx, "stale-resp"); err != nil || exists {
		t.Fatalf("expired response takeover: %v %v", exists, err)
	}
	// Safe default TTLs always populate expires_at so crashed workers cannot deadlock keys.
	defaultStore, err := NewIdempotencyStore(coll)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coll.InsertOne(ctx, idempotencyDoc{Key: "stale-2", Status: "IN_PROGRESS", UpdatedAt: past, ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if exists, _, err := defaultStore.Lock(ctx, "stale-2"); err != nil || exists {
		t.Fatalf("takeover with default TTL: %v %v", exists, err)
	}
	if err := defaultStore.Save(ctx, "stale-2", resp); err != nil {
		t.Fatal(err)
	}
	if n, _ := coll.CountDocuments(ctx, bson.D{{Key: "_id", Value: "stale-2"}, {Key: "expires_at", Value: bson.D{{Key: "$type", Value: "date"}}}}); n != 1 {
		t.Fatal("default TTL must populate expires_at as a BSON Date")
	}
}

func TestIntegrationDriverErrorPaths(t *testing.T) {
	db := testDB(t)
	coll := db.Collection("errs")
	d, err := newDriverCollection(coll)
	if err != nil {
		t.Fatal(err)
	}
	ctx := canceledCtx()
	if err := d.insertOne(ctx, bson.D{{Key: "_id", Value: 1}}); err == nil {
		t.Error("insertOne must surface driver errors")
	}
	if _, err := d.updateOne(ctx, bson.D{}, bson.D{{Key: "$set", Value: bson.D{{Key: "a", Value: 1}}}}, false); err == nil {
		t.Error("updateOne must surface driver errors")
	}
	var doc bson.M
	if _, err := d.findOne(ctx, bson.D{}, nil, &doc); err == nil {
		t.Error("findOne must surface driver errors")
	}
	if _, err := d.findOneAndUpdate(ctx, bson.D{}, bson.D{{Key: "$set", Value: bson.D{{Key: "a", Value: 1}}}}, nil, &doc); err == nil {
		t.Error("findOneAndUpdate must surface driver errors")
	}
	if _, err := d.findOneAndUpsert(ctx, bson.D{{Key: "_id", Value: "u"}}, bson.D{{Key: "$inc", Value: bson.D{{Key: "n", Value: 1}}}}, &doc); err == nil {
		t.Error("findOneAndUpsert must surface driver errors")
	}
	if _, err := d.findOneAndDelete(ctx, bson.D{{Key: "_id", Value: "u"}}, &doc); err == nil {
		t.Error("findOneAndDelete must surface driver errors")
	}
	if err := d.createIndexes(ctx, []indexSpec{{Keys: bson.D{{Key: "a", Value: 1}}}}); err == nil {
		t.Error("createIndexes must surface driver errors")
	}
	if _, err := d.deleteOne(ctx, bson.D{}); err == nil {
		t.Error("deleteOne must surface driver errors")
	}
	if _, err := d.deleteMany(ctx, bson.D{}); err == nil {
		t.Error("deleteMany must surface driver errors")
	}
	var docs []bson.M
	if err := d.find(ctx, bson.D{}, nil, 0, &docs); err == nil {
		t.Error("find must surface driver errors")
	}
	if err := ensureIndexes(ctx, coll, []indexSpec{{Keys: bson.D{{Key: "a", Value: 1}}}}); err == nil {
		t.Error("ensureIndexes must surface driver errors")
	}

	// Happy paths for plain and sorted/limited reads.
	live := context.Background()
	for i := range 3 {
		if err := d.insertOne(live, bson.D{{Key: "_id", Value: i}, {Key: "v", Value: i}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.find(live, bson.D{}, bson.D{{Key: "v", Value: -1}}, 2, &docs); err != nil || len(docs) != 2 {
		t.Fatalf("find: %v %v", docs, err)
	}
	if ok, err := d.findOne(live, bson.D{}, bson.D{{Key: "v", Value: -1}}, &doc); err != nil || !ok {
		t.Fatalf("findOne: %v %v", ok, err)
	}
	if ok, err := d.findOne(live, bson.D{{Key: "v", Value: 99}}, nil, &doc); err != nil || ok {
		t.Fatalf("findOne miss: %v %v", ok, err)
	}
	if ok, err := d.findOneAndUpdate(live, bson.D{}, bson.D{{Key: "$set", Value: bson.D{{Key: "x", Value: 1}}}}, bson.D{{Key: "v", Value: 1}}, &doc); err != nil || !ok {
		t.Fatalf("findOneAndUpdate: %v %v", ok, err)
	}
	if ok, err := d.findOneAndUpsert(live, bson.D{{Key: "_id", Value: "upsert-1"}}, bson.D{{Key: "$inc", Value: bson.D{{Key: "n", Value: 1}}}}, &doc); err != nil || !ok {
		t.Fatalf("findOneAndUpsert: %v %v", ok, err)
	}
	if ok, err := d.findOneAndDelete(live, bson.D{{Key: "_id", Value: "upsert-1"}}, &doc); err != nil || !ok {
		t.Fatalf("findOneAndDelete: %v %v", ok, err)
	}
	if ok, err := d.findOneAndDelete(live, bson.D{{Key: "_id", Value: "upsert-1"}}, &doc); err != nil || ok {
		t.Fatalf("findOneAndDelete miss: %v %v", ok, err)
	}
	if err := d.createIndexes(live, []indexSpec{{Keys: bson.D{{Key: "v", Value: 1}}}}); err != nil {
		t.Fatalf("createIndexes: %v", err)
	}
	if n, err := d.deleteOne(live, bson.D{{Key: "v", Value: 0}}); err != nil || n != 1 {
		t.Fatalf("deleteOne: %d %v", n, err)
	}
	if n, err := d.deleteMany(live, bson.D{{Key: "v", Value: bson.D{{Key: "$gte", Value: 1}}}}); err != nil || n != 2 {
		t.Fatalf("deleteMany: %d %v", n, err)
	}
	if n, err := d.updateOne(live, bson.D{{Key: "_id", Value: "new"}}, bson.D{{Key: "$set", Value: bson.D{{Key: "a", Value: 1}}}}, true); err != nil || n != 1 {
		t.Fatalf("upsert: %d %v", n, err)
	}
}

func TestIntegrationRevocation(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	coll := db.Collection(DefaultRevocationCollection)
	if err := EnsureRevocationIndexes(ctx, coll); err != nil {
		t.Fatal(err)
	}
	store, err := NewRevocationStore(coll)
	if err != nil {
		t.Fatal(err)
	}

	checker, err := revocation.NewChecker(store,
		revocation.WithPositiveTTL(0),
		revocation.WithNegativeTTL(0),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Token revocation + monotonic non-downgrade.
	if ok, err := checker.IsTokenRevoked(ctx, "jti-live-1"); err != nil || ok {
		t.Fatalf("fresh token: ok=%v err=%v", ok, err)
	}
	longExp := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Millisecond)
	if err := checker.RevokeToken(ctx, "jti-live-1", longExp); err != nil {
		t.Fatal(err)
	}
	// Shorter expiry and already-expired writes must not shorten or remove an active revocation.
	if err := store.Revoke(ctx, revocation.KindToken, "jti-live-1", time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.Revoke(ctx, revocation.KindToken, "jti-live-1", time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	var tokDoc revocationDoc
	if err := coll.FindOne(ctx, bson.D{{Key: "kind", Value: "token"}, {Key: "id", Value: "jti-live-1"}}).Decode(&tokDoc); err != nil {
		t.Fatal(err)
	}
	if tokDoc.ExpiresAt == nil || !tokDoc.ExpiresAt.Equal(longExp) {
		t.Fatalf("active token expiry must not shorten: got=%v want=%v", tokDoc.ExpiresAt, longExp)
	}
	if ok, err := checker.IsTokenRevoked(ctx, "jti-live-1"); err != nil || !ok {
		t.Fatalf("revoked token must stay revoked: ok=%v err=%v", ok, err)
	}

	// Permanent revocation omits expires_at so MongoDB TTL never evicts it.
	if err := store.Revoke(ctx, revocation.KindToken, "jti-perm-1", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n, err := coll.CountDocuments(ctx, bson.D{{Key: "kind", Value: "token"}, {Key: "id", Value: "jti-perm-1"}, {Key: "expires_at", Value: bson.D{{Key: "$exists", Value: false}}}}); err != nil || n != 1 {
		t.Fatalf("permanent revocation must omit expires_at: n=%d err=%v", n, err)
	}

	// Subject revocation with monotonic cutoff timestamp.
	t1 := time.Now().UTC().Add(-5 * time.Second).Truncate(time.Microsecond)
	t2 := t1.Add(3 * time.Second)
	if err := store.RevokeSubjectAt(ctx, "sub-live-1", t2, longExp); err != nil {
		t.Fatal(err)
	}
	// Earlier revokedAt must never downgrade the stored cutoff.
	if err := store.RevokeSubjectAt(ctx, "sub-live-1", t1, longExp); err != nil {
		t.Fatal(err)
	}
	revAt, ok, err := store.SubjectRevokedAt(ctx, "sub-live-1")
	if err != nil || !ok || !revAt.Equal(t2) {
		t.Fatalf("SubjectRevokedAt must preserve later cutoff: revAt=%v ok=%v err=%v want=%v", revAt, ok, err, t2)
	}
	if revoked, err := checker.IsSubjectRevokedBefore(ctx, "sub-live-1", t1); err != nil || !revoked {
		t.Fatalf("pre-cutoff token must be revoked: %v %v", revoked, err)
	}
	if revoked, err := checker.IsSubjectRevokedBefore(ctx, "sub-live-1", t2.Add(time.Second)); err != nil || revoked {
		t.Fatalf("post-cutoff token must be allowed: %v %v", revoked, err)
	}

	// Concurrent upserts on the same (kind, id) survive SERVER-14322 cleanly.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := store.Revoke(ctx, revocation.KindToken, "jti-concurrent", longExp); err != nil {
				t.Errorf("concurrent Revoke: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok, err := store.IsRevoked(ctx, revocation.KindToken, "jti-concurrent"); err != nil || !ok {
		t.Fatalf("concurrent revoked token: ok=%v err=%v", ok, err)
	}
}

func TestIntegrationConnectAndMonitor(t *testing.T) {
	_ = testDB(t) // enforces MONGO_TEST_URL / REQUIRE_INTEGRATION guard
	uri := os.Getenv("MONGO_TEST_URL")
	ctx := context.Background()

	mon := NewMetricsMonitor()
	client, err := Connect(ctx, uri,
		WithAppName("go-app-kit-integration"),
		WithMaxPoolSize(8),
		WithMinPoolSize(1),
		WithConnectTimeout(5*time.Second),
		WithTimeout(10*time.Second),
		WithNilSliceAsEmpty(true),
		WithServerAPI(options.ServerAPI(options.ServerAPIVersion1)),
		WithMonitor(mon.CommandMonitor()),
		WithPoolMonitor(mon.PoolMonitor()),
	)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if err := Ping(ctx, client); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := client.Disconnect(ctx); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}

	snap := mon.Snapshot()
	if snap.Started == 0 || snap.Succeeded == 0 || snap.Commands["ping"].Succeeded < 2 {
		t.Fatalf("expected recorded ping commands in MetricsMonitor: %+v", snap)
	}
	if snap.Pool.Created == 0 || snap.Pool.WaitCount == 0 {
		t.Fatalf("expected recorded pool events in MetricsMonitor: %+v", snap.Pool)
	}
}

func TestIntegrationRuntimeSettings(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	coll := db.Collection(DefaultRuntimeSettingsCollection)
	store, err := NewRuntimeSettingsStore(coll)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := runtimesettings.New(store, runtimesettings.WithTTL(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(ctx, "rate.limit", "500", "ops-1"); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(ctx, "feature.banner", "enabled", "ops-2"); err != nil {
		t.Fatal(err)
	}
	rec, ok, err := store.GetEntry(ctx, "rate.limit")
	if err != nil || !ok || rec.Value != "500" || rec.Version != 1 || rec.UpdatedBy != "ops-1" || rec.UpdatedAt.IsZero() {
		t.Fatalf("GetEntry: rec=%+v ok=%v err=%v", rec, ok, err)
	}
	// Optimistic concurrency CAS create-only (expectedVersion=0) and update (expectedVersion>0).
	casV1, err := store.SetIfVersion(ctx, "cas.dollar", "$5", "ops-cas", 0)
	if err != nil || casV1.Version != 1 || casV1.Value != "$5" || casV1.UpdatedAt.IsZero() {
		t.Fatalf("SetIfVersion create: rec=%+v err=%v", casV1, err)
	}
	if _, err := store.SetIfVersion(ctx, "cas.dollar", "dup", "ops-cas", 0); !errors.Is(err, ErrSettingVersionConflict) {
		t.Fatalf("SetIfVersion duplicate create: %v", err)
	}
	casV2, err := store.SetIfVersion(ctx, "cas.dollar", "updated", "ops-cas-2", casV1.Version)
	if err != nil || casV2.Version != 2 || casV2.Value != "updated" {
		t.Fatalf("SetIfVersion update: rec=%+v err=%v", casV2, err)
	}
	if _, err := store.SetIfVersion(ctx, "cas.dollar", "stale", "ops-cas", casV1.Version); !errors.Is(err, ErrSettingVersionConflict) {
		t.Fatalf("SetIfVersion stale conflict: %v", err)
	}
	if err := store.Delete(ctx, "cas.dollar"); err != nil {
		t.Fatal(err)
	}
	entries, err := store.ListEntries(ctx)
	if err != nil || len(entries) != 2 || entries[0].Key != "feature.banner" || entries[1].Key != "rate.limit" {
		t.Fatalf("ListEntries: %+v err=%v", entries, err)
	}
	if err := cfg.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Int("rate.limit", 10, 1, 1000); got != 500 {
		t.Fatalf("runtimesettings Int = %d, want 500", got)
	}
	if err := store.Delete(ctx, "rate.limit"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.GetEntry(ctx, "rate.limit"); err != nil || ok {
		t.Fatalf("deleted entry must not exist: ok=%v err=%v", ok, err)
	}
}

func TestIntegrationOAuthState(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	coll := db.Collection(DefaultOAuthStateCollection)
	if err := EnsureOAuthStateIndexes(ctx, coll); err != nil {
		t.Fatal(err)
	}
	store, err := NewOAuthStateStore(coll)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	rawState := "live-oauth-state-token-" + uuid.NewString()
	if err := store.Save(ctx, rawState, []byte(`{"pkce":"v1"}`), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, rawState, []byte(`{"pkce":"v2"}`), 5*time.Minute); !errors.Is(err, ErrOAuthStateExists) {
		t.Fatalf("duplicate Save must fail closed: %v", err)
	}
	// Raw plaintext token must never exist as _id.
	if n, err := coll.CountDocuments(ctx, bson.D{{Key: "_id", Value: rawState}}); err != nil || n != 0 {
		t.Fatalf("raw state must not be stored in plaintext: n=%d err=%v", n, err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload, err := store.Consume(ctx, rawState)
			if err == nil {
				if string(payload) != `{"pkce":"v1"}` {
					t.Errorf("unexpected payload: %q", payload)
				}
				wins.Add(1)
			} else if !errors.Is(err, ErrOAuthStateNotFound) {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("single-use Consume must succeed once, got %d", wins.Load())
	}
	// Expired state must return ErrOAuthStateNotFound immediately.
	expiredStore, err := NewOAuthStateStore(coll, WithOAuthStateClock(func() time.Time { return time.Now().UTC().Add(-time.Hour) }))
	if err != nil {
		t.Fatal(err)
	}
	if err := expiredStore.Save(ctx, "expired-state", []byte("x"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Consume(ctx, "expired-state"); !errors.Is(err, ErrOAuthStateNotFound) {
		t.Fatalf("expired state must return ErrOAuthStateNotFound, got %v", err)
	}
	// Non-date expires_at (e.g. BSON Timestamp which orders above Date in $expr) must never be consumed.
	corruptDigest, err := hashOAuthState("corrupt-ts-state")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coll.InsertOne(ctx, bson.D{
		{Key: "_id", Value: corruptDigest},
		{Key: "payload", Value: []byte("forged")},
		{Key: "expires_at", Value: bson.Timestamp{T: 4294967295, I: 1}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Consume(ctx, "corrupt-ts-state"); !errors.Is(err, ErrOAuthStateNotFound) {
		t.Fatalf("non-date expires_at must be rejected by BSON $type date check, got %v", err)
	}
}

func TestIntegrationCacheEpoch(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	coll := db.Collection(DefaultCacheEpochCollection)
	store, err := NewCacheEpochStore(coll)
	if err != nil {
		t.Fatal(err)
	}
	if g, u, err := store.ReadEpochs(ctx, "u-1"); err != nil || g != 0 || u != 0 {
		t.Fatalf("empty epochs: g=%d u=%d err=%v", g, u, err)
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := store.BumpGlobal(ctx); err != nil {
				t.Errorf("BumpGlobal: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := store.BumpUser(ctx, "u-1"); err != nil {
				t.Errorf("BumpUser: %v", err)
			}
		}()
	}
	wg.Wait()
	if g, u, err := store.ReadEpochs(ctx, "u-1"); err != nil || g != 10 || u != 10 {
		t.Fatalf("epochs after 10 concurrent bumps: g=%d u=%d err=%v", g, u, err)
	}
	if g, u, err := store.ReadEpochs(ctx, ""); err != nil || g != 10 || u != 0 {
		t.Fatalf("global-only ReadEpochs: g=%d u=%d err=%v", g, u, err)
	}
}

func TestIntegrationPushDevices(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	coll := db.Collection(DefaultPushDeviceCollection)
	if err := EnsurePushDeviceIndexes(ctx, coll); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	now := t0
	var nowMu sync.Mutex
	store, err := NewPushDeviceStore(coll, WithPushDeviceClock(func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureIndexes(ctx); err != nil {
		t.Fatal(err)
	}

	// Register out-of-order devices for user-a across WebPush and FCM transports.
	exp := int64(1799999999000)
	wp := validTestWebPushSubscription(t, &exp)
	devZ, err := store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID:       "tenant-1",
		UserID:         "user-a",
		DeviceID:       "dev-z",
		Transport:      notifications.PushTransportWebVAPID,
		Platform:       notifications.PushPlatformWebDesktop,
		WebPush:        wp,
		Locale:         "en-IN",
		Timezone:       "Asia/Kolkata",
		AppVersion:     "2.0.0",
		ConsentVersion: "v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	devA, err := store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID:  "tenant-1",
		UserID:    "user-a",
		DeviceID:  "dev-a",
		Transport: notifications.PushTransportFCMAndroid,
		Platform:  notifications.PushPlatformAndroid,
		Token:     "fcm-token-a",
		Timezone:  "UTC",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Device for another tenant with the same deviceId must remain isolated.
	if _, err := store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID:  "tenant-2",
		UserID:    "user-a",
		DeviceID:  "dev-a",
		Transport: notifications.PushTransportFCMIOS,
		Platform:  notifications.PushPlatformIOS,
		Token:     "fcm-token-t2",
	}); err != nil {
		t.Fatal(err)
	}

	active, err := store.ListActiveDevices(ctx, "tenant-1", "user-a")
	if err != nil || len(active) != 2 || active[0].DeviceID != "dev-a" || active[1].DeviceID != "dev-z" {
		t.Fatalf("ListActiveDevices ordering: got=%+v err=%v", active, err)
	}
	if active[1].WebPush == nil || active[1].WebPush.Endpoint != wp.Endpoint || active[1].WebPush.ExpirationTime == nil || *active[1].WebPush.ExpirationTime != exp {
		t.Fatalf("WebPush round-trip mismatch: %+v", active[1].WebPush)
	}

	// Wrong user must not revoke user-a's device.
	if err := store.RevokeDevice(ctx, "tenant-1", "user-b", "dev-z"); err != nil {
		t.Fatal(err)
	}
	if list, err := store.ListActiveDevices(ctx, "tenant-1", "user-a"); err != nil || len(list) != 2 {
		t.Fatalf("cross-user revoke must not affect user-a: len=%d err=%v", len(list), err)
	}

	// Owner revokes dev-z; repeated revoke preserves original revoked_at.
	nowMu.Lock()
	now = t0.Add(time.Minute)
	nowMu.Unlock()
	if err := store.RevokeDevice(ctx, "tenant-1", "user-a", "dev-z"); err != nil {
		t.Fatal(err)
	}
	nowMu.Lock()
	now = t0.Add(2 * time.Minute)
	nowMu.Unlock()
	if err := store.RevokeDevice(ctx, "tenant-1", "user-a", "dev-z"); err != nil {
		t.Fatal(err)
	}
	var revDoc pushDeviceDoc
	if err := coll.FindOne(ctx, bson.D{{Key: "tenant_id", Value: "tenant-1"}, {Key: "device_id", Value: "dev-z"}}).Decode(&revDoc); err != nil {
		t.Fatal(err)
	}
	if revDoc.RevokedAt == nil || !revDoc.RevokedAt.UTC().Equal(t0.Add(time.Minute)) {
		t.Fatalf("repeated revoke must preserve original revoked_at, got %v", revDoc.RevokedAt)
	}

	// Atomic rebinding of revoked dev-z to user-b on FCM clears revoked_at, web_push, and consent_version,
	// while preserving original _id and created_at.
	nowMu.Lock()
	now = t0.Add(5 * time.Minute)
	nowMu.Unlock()
	rebound, err := store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID:  "tenant-1",
		UserID:    "user-b",
		DeviceID:  "dev-z",
		Transport: notifications.PushTransportFCMWeb,
		Platform:  notifications.PushPlatformWebDesktop,
		Token:     "fcm-token-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rebound.ID != devZ.ID || !rebound.CreatedAt.Equal(devZ.CreatedAt) {
		t.Fatalf("rebind must preserve ID and CreatedAt: rebound=%+v orig=%+v", rebound, devZ)
	}
	if rebound.UserID != "user-b" || rebound.RevokedAt != nil || rebound.WebPush != nil || rebound.Token != "fcm-token-b" || rebound.ConsentVersion != "" {
		t.Fatalf("rebind did not reset ownership/transport/consent: %+v", rebound)
	}
	if !rebound.UpdatedAt.Equal(t0.Add(5*time.Minute)) || !rebound.LastSeenAt.Equal(t0.Add(5*time.Minute)) {
		t.Fatalf("rebind did not advance timestamps: %+v", rebound)
	}

	// Concurrent UpsertDevice contention on the same (tenant_id, device_id) yields exactly 1 document.
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, uErr := store.UpsertDevice(ctx, notifications.PushDevice{
				TenantID:  "tenant-1",
				UserID:    "user-c",
				DeviceID:  "dev-race",
				Transport: notifications.PushTransportFCMAndroid,
				Token:     "tok-race",
			}); uErr != nil {
				t.Errorf("concurrent UpsertDevice: %v", uErr)
			}
		}()
	}
	wg.Wait()
	if n, err := coll.CountDocuments(ctx, bson.D{{Key: "tenant_id", Value: "tenant-1"}, {Key: "device_id", Value: "dev-race"}}); err != nil || n != 1 {
		t.Fatalf("expected 1 document after concurrent upsert, got n=%d err=%v", n, err)
	}

	// Revoke dev-a for user-a, add another active device, then DeleteUserDevices removes both active & revoked.
	if err := store.RevokeDevice(ctx, "tenant-1", "user-a", devA.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertDevice(ctx, notifications.PushDevice{
		TenantID:  "tenant-1",
		UserID:    "user-a",
		DeviceID:  "dev-active-2",
		Transport: notifications.PushTransportFCMAndroid,
		Token:     "tok-a2",
	}); err != nil {
		t.Fatal(err)
	}
	deleted, err := store.DeleteUserDevices(ctx, "tenant-1", "user-a")
	if err != nil || deleted != 2 {
		t.Fatalf("DeleteUserDevices: deleted=%d err=%v", deleted, err)
	}
	// Other users and other tenants remain untouched.
	if list, err := store.ListActiveDevices(ctx, "tenant-1", "user-b"); err != nil || len(list) != 1 {
		t.Fatalf("user-b devices affected: len=%d err=%v", len(list), err)
	}
	if list, err := store.ListActiveDevices(ctx, "tenant-2", "user-a"); err != nil || len(list) != 1 {
		t.Fatalf("tenant-2 devices affected: len=%d err=%v", len(list), err)
	}
}
