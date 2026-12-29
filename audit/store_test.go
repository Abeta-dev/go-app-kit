package audit_test

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/google/uuid"
)

func TestComputeHashV2_And_VerifyChainV2(t *testing.T) {
	baseTime := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	t.Run("delimiter collision immunity vs V1", func(t *testing.T) {
		id := uuid.New()
		ev1 := audit.Event{
			ID:         id,
			Action:     "A|B",
			EntityType: "C",
			EntityID:   "1",
			CreatedAt:  baseTime,
		}
		ev2 := audit.Event{
			ID:         id,
			Action:     "A",
			EntityType: "B|C",
			EntityID:   "1",
			CreatedAt:  baseTime,
		}
		// V1 collides on pipe delimiter
		if audit.ComputeHash("", ev1) != audit.ComputeHash("", ev2) {
			t.Fatalf("expected legacy V1 pipe delimiter collision test vector")
		}
		// V2 is collision-free
		h1, err := audit.ComputeHashV2("", ev1)
		if err != nil {
			t.Fatalf("ComputeHashV2 ev1: %v", err)
		}
		h2, err := audit.ComputeHashV2("", ev2)
		if err != nil {
			t.Fatalf("ComputeHashV2 ev2: %v", err)
		}
		if h1 == h2 {
			t.Fatalf("ComputeHashV2 must never collide across pipe-delimited fields")
		}
	})

	t.Run("marshal errors on unmarshalable states and diff", func(t *testing.T) {
		if _, err := audit.ComputeHashV2("", audit.Event{BeforeState: map[string]any{"bad": make(chan int)}}); err == nil {
			t.Fatalf("expected before_state marshal error")
		}
		if _, err := audit.ComputeHashV2("", audit.Event{AfterState: map[string]any{"bad": make(chan int)}}); err == nil {
			t.Fatalf("expected after_state marshal error")
		}
		if _, err := audit.ComputeHashV2("", audit.Event{Diff: map[string]audit.FieldDiff{"bad": {New: make(chan int)}}}); err == nil {
			t.Fatalf("expected diff marshal error")
		}
	})

	t.Run("full integrity envelope tamper detection", func(t *testing.T) {
		ev := audit.Event{
			ID:       uuid.New(),
			TenantID: "tenant-alpha",
			Actor: audit.Actor{
				ID:        "usr-1",
				Email:     "alice@example.com",
				Role:      "ADMIN",
				IPAddress: "198.51.100.10",
				UserAgent: "cli/1.0",
			},
			Action:      "UPDATE_PLAN",
			EntityType:  "Subscription",
			EntityID:    "SUB-100",
			BeforeState: map[string]any{"tier": "starter", "seats": 5},
			AfterState:  map[string]any{"tier": "enterprise", "seats": 25},
			Diff:        map[string]audit.FieldDiff{"tier": {Old: "starter", New: "enterprise"}},
			Comment:     "approved upgrade",
			Metadata:    map[string]string{"ticket": "OPS-42"},
			CreatedAt:   baseTime,
		}
		h, err := audit.ComputeHashV2("", ev)
		if err != nil {
			t.Fatalf("ComputeHashV2: %v", err)
		}
		ev.Hash = h
		// Also include chain-envelope metadata keys + matching tenant_id (simulating DB JSONB rehydration)
		ev.Metadata = map[string]string{
			"ticket":       "OPS-42",
			"prev_hash":    "",
			"hash":         h,
			"hash_version": "v2",
			"tenant_id":    "tenant-alpha",
		}
		if res := audit.VerifyChainV2([]audit.Event{ev}, ""); !res.Valid || res.Checked != 1 || res.FailedIndex != -1 {
			t.Fatalf("expected valid V2 chain after envelope rehydration, got %+v", res)
		}

		// Metadata containing ONLY envelope keys hashes identically to nil metadata
		bareEv := audit.Event{ID: uuid.New(), Action: "PING", EntityType: "Sys", EntityID: "1", CreatedAt: baseTime}
		bareHash, err := audit.ComputeHashV2("", bareEv)
		if err != nil {
			t.Fatalf("ComputeHashV2 bare: %v", err)
		}
		bareEv.Metadata = map[string]string{"prev_hash": "", "hash": bareHash, "hash_version": "v2"}
		if res := audit.VerifyChainV2([]audit.Event{bareEv}, ""); !res.Valid {
			t.Fatalf("expected bare rehydrated event to verify, got %+v", res)
		}

		mutations := []struct {
			name   string
			mutate func(*audit.Event)
		}{
			{"tampered TenantID", func(e *audit.Event) { e.TenantID = "tenant-evil" }},
			{"tampered Actor.Email", func(e *audit.Event) { e.Actor.Email = "mallory@example.com" }},
			{"tampered Actor.Role", func(e *audit.Event) { e.Actor.Role = "VIEWER" }},
			{"tampered Actor.IPAddress", func(e *audit.Event) { e.Actor.IPAddress = "10.0.0.1" }},
			{"tampered Actor.UserAgent", func(e *audit.Event) { e.Actor.UserAgent = "bot/2.0" }},
			{"tampered BeforeState", func(e *audit.Event) { e.BeforeState = map[string]any{"tier": "free", "seats": 5} }},
			{"tampered AfterState", func(e *audit.Event) { e.AfterState = map[string]any{"tier": "enterprise", "seats": 999} }},
			{"tampered Diff", func(e *audit.Event) { e.Diff = map[string]audit.FieldDiff{"tier": {Old: "starter", New: "pro"}} }},
			{"tampered user Metadata", func(e *audit.Event) { e.Metadata = map[string]string{"ticket": "OPS-99"} }},
			{"tampered CreatedAt microsecond", func(e *audit.Event) { e.CreatedAt = e.CreatedAt.Add(time.Microsecond) }},
		}
		for _, tc := range mutations {
			t.Run(tc.name, func(t *testing.T) {
				tampered := ev
				tc.mutate(&tampered)
				res := audit.VerifyChainV2([]audit.Event{tampered}, "")
				if res.Valid || !errors.Is(res.Err, audit.ErrHashMismatch) {
					t.Fatalf("%s: expected ErrHashMismatch, got %+v", tc.name, res)
				}
			})
		}

		// Sub-microsecond nanosecond truncation matches PostgreSQL TIMESTAMPTZ precision
		nanoEv := ev
		nanoEv.CreatedAt = baseTime.Add(123*time.Microsecond + 789*time.Nanosecond)
		nanoEv.Metadata = map[string]string{"ticket": "OPS-42", "tenant_id": "pre-existing-legacy"}
		nanoHash, err := audit.ComputeHashV2("", nanoEv)
		if err != nil {
			t.Fatalf("ComputeHashV2 nano: %v", err)
		}
		// Simulate PostgreSQL TIMESTAMPTZ microsecond truncation and pgstore overwriting metadata["tenant_id"]
		nanoEv.CreatedAt = nanoEv.CreatedAt.UTC().Truncate(time.Microsecond)
		nanoEv.Hash = nanoHash
		nanoEv.Metadata = map[string]string{"ticket": "OPS-42", "tenant_id": "tenant-alpha", "hash": nanoHash}
		if res := audit.VerifyChainV2([]audit.Event{nanoEv}, ""); !res.Valid {
			t.Fatalf("expected TIMESTAMPTZ microsecond round-trip and tenant_id overwrite to verify cleanly, got %+v", res)
		}

		// Reserved "tenant_id" metadata key is filtered unconditionally even on global (TenantID == "") events
		globalEv := audit.Event{
			ID:         uuid.New(),
			Action:     "GLOBAL_OP",
			EntityType: "Sys",
			EntityID:   "1",
			Metadata:   map[string]string{"tenant_id": "victim", "note": "ok"},
			CreatedAt:  baseTime,
		}
		globalHash, err := audit.ComputeHashV2("", globalEv)
		if err != nil {
			t.Fatalf("ComputeHashV2 global: %v", err)
		}
		globalEv.Hash = globalHash
		globalEv.Metadata = map[string]string{"note": "ok"}
		if res := audit.VerifyChainV2([]audit.Event{globalEv}, ""); !res.Valid {
			t.Fatalf("expected global event to verify identically after stripping reserved tenant_id metadata, got %+v", res)
		}

		// Unmarshalable field during VerifyChainV2 surfaces marshal error
		badEv := ev
		badEv.AfterState = map[string]any{"bad": make(chan int)}
		badRes := audit.VerifyChainV2([]audit.Event{badEv}, "")
		if badRes.Valid || badRes.Err == nil {
			t.Fatalf("expected error for unmarshalable event in VerifyChainV2, got %+v", badRes)
		}
	})
}

type failingAuditStore struct {
	appendErr   error
	lastHashErr error
	appendHook  func(ctx context.Context, ev audit.Event)
	inner       *audit.MemoryStore
}

func (f *failingAuditStore) Append(ctx context.Context, ev audit.Event) error {
	if f.appendHook != nil {
		f.appendHook(ctx, ev)
	}
	if f.appendErr != nil {
		return f.appendErr
	}
	return f.inner.Append(ctx, ev)
}

func (f *failingAuditStore) LastHash(ctx context.Context, tenantID string) (string, error) {
	if f.lastHashErr != nil {
		return "", f.lastHashErr
	}
	return f.inner.LastHash(ctx, tenantID)
}

func TestMemoryStore_And_DriverAgnosticRecorder(t *testing.T) {
	t.Run("NewRecorder rejects nil store", func(t *testing.T) {
		if _, err := audit.NewRecorder(nil); !errors.Is(err, audit.ErrMissingStore) {
			t.Fatalf("expected ErrMissingStore, got %v", err)
		}
	})

	t.Run("MemoryStore context cancellation and defensive cloning", func(t *testing.T) {
		store := audit.NewMemoryStore()
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := store.Append(canceledCtx, audit.Event{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on Append, got %v", err)
		}
		if _, err := store.LastTail(canceledCtx, "t1"); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on LastTail, got %v", err)
		}
		if _, err := store.LastHash(canceledCtx, "t1"); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on LastHash, got %v", err)
		}

		nestedMap := map[string]any{"inner": "orig"}
		nestedSlice := []any{"elem-0", map[string]any{"deep": 1}}
		var nilSlice []any
		orig := audit.Event{
			ID:          uuid.New(),
			TenantID:    "t1",
			Action:      "CREATE",
			BeforeState: map[string]any{"a": 1, "nested": nestedMap, "list": nestedSlice, "empty": nilSlice},
			AfterState:  map[string]any{"a": 2, "nested": map[string]any{"inner": "after"}},
			Diff:        map[string]audit.FieldDiff{"a": {Old: nestedMap, New: nestedSlice}},
			Metadata:    map[string]string{"k": "v"},
			Hash:        "abc",
		}
		if err := store.Append(context.Background(), orig); err != nil {
			t.Fatalf("Append: %v", err)
		}
		orig.Metadata["k"] = "mutated"
		orig.BeforeState["a"] = 99
		nestedMap["inner"] = "mutated-nested"
		nestedSlice[0] = "mutated-elem"
		nestedSlice[1].(map[string]any)["deep"] = 999
		orig.AfterState["a"] = 99
		orig.Diff["a"] = audit.FieldDiff{Old: 99, New: 99}

		events := store.Events()
		if len(events) != 1 || events[0].Metadata["k"] != "v" || events[0].BeforeState["a"] != 1 {
			t.Fatalf("MemoryStore failed defensive clone: %+v", events)
		}
		clonedNested := events[0].BeforeState["nested"].(map[string]any)
		clonedList := events[0].BeforeState["list"].([]any)
		clonedDiffOld := events[0].Diff["a"].Old.(map[string]any)
		if clonedNested["inner"] != "orig" || clonedList[0] != "elem-0" || clonedList[1].(map[string]any)["deep"] != 1 || clonedDiffOld["inner"] != "orig" {
			t.Fatalf("MemoryStore failed deep clone of nested maps/slices: %+v", events[0])
		}
		if events[0].BeforeState["empty"].([]any) != nil {
			t.Fatalf("expected nil []any to stay nil after deep clone")
		}
		if got, err := store.LastHash(context.Background(), "t1"); err != nil || got != "abc" {
			t.Fatalf("LastHash = (%q, %v), want (abc, nil)", got, err)
		}

		// RecordAsync deep-clones before queueing so immediate caller mutation never races
		asyncRec, err := audit.NewRecorder(store, audit.WithWorkers(2), audit.WithQueueSize(16), audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder async clone: %v", err)
		}
		raceBefore := map[string]any{"nested": map[string]any{"k": "v1"}, "items": []any{"a"}}
		raceEv := audit.Event{
			TenantID:    "race-tenant",
			Action:      "ASYNC_DEEP_CLONE",
			EntityType:  "Doc",
			EntityID:    "R1",
			BeforeState: raceBefore,
			AfterState:  map[string]any{"nested": map[string]any{"k": "v2"}},
			Metadata:    map[string]string{"src": "orig"},
		}
		if err := asyncRec.RecordAsync(raceEv); err != nil {
			t.Fatalf("RecordAsync: %v", err)
		}
		raceBefore["nested"].(map[string]any)["k"] = "mutated-concurrently"
		raceBefore["items"].([]any)[0] = "mutated-item"
		raceEv.Metadata["src"] = "mutated"
		asyncRec.Close()
		raceStored := store.EventsByTenant("race-tenant")
		if len(raceStored) != 1 || raceStored[0].BeforeState["nested"].(map[string]any)["k"] != "v1" || raceStored[0].Metadata["src"] != "orig" {
			t.Fatalf("RecordAsync failed to isolate caller mutations: %+v", raceStored)
		}
		if res := audit.VerifyChainV2(raceStored, ""); !res.Valid {
			t.Fatalf("RecordAsync chain invalid after caller mutation: %+v", res)
		}
	})

	t.Run("multi-tenant V2 chain, cold restart continuity, and V1 interop", func(t *testing.T) {
		store := audit.NewMemoryStore()
		silentLogger := slog.New(slog.NewTextHandler(io.Discard, nil))

		rec1, err := audit.NewRecorder(
			store,
			nil,
			audit.WithWorkers(2),
			audit.WithQueueSize(16),
			audit.WithLogger(silentLogger),
			audit.WithQueueFullPolicy(audit.PolicyFallbackSync),
			audit.WithRecorderSyncFallbackTimeout(time.Second),
			audit.WithHashVersion(audit.HashVersionV2),
		)
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}

		ctx := context.Background()
		for i := 0; i < 3; i++ {
			evA := audit.Event{TenantID: "tenant-a", Action: fmt.Sprintf("A_%d", i), EntityType: "Doc", EntityID: fmt.Sprintf("D%d", i)}
			evB := audit.Event{TenantID: "tenant-b", Action: fmt.Sprintf("B_%d", i), EntityType: "Doc", EntityID: fmt.Sprintf("D%d", i)}
			if err := rec1.Record(ctx, evA); err != nil {
				t.Fatalf("Record A: %v", err)
			}
			if err := rec1.RecordAsync(evB); err != nil {
				t.Fatalf("RecordAsync B: %v", err)
			}
		}
		rec1.Close()

		// Cold-start a brand-new Recorder against the same store; it must load tail hash cleanly!
		rec2, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder cold: %v", err)
		}
		defer rec2.Close()

		if err := rec2.Record(ctx, audit.Event{TenantID: "tenant-a", Action: "A_COLD", EntityType: "Doc", EntityID: "D9"}); err != nil {
			t.Fatalf("cold Record A: %v", err)
		}
		if err := rec2.Record(ctx, audit.Event{TenantID: "tenant-b", Action: "B_COLD", EntityType: "Doc", EntityID: "D9"}); err != nil {
			t.Fatalf("cold Record B: %v", err)
		}
		if err := rec2.Record(ctx, audit.Event{TenantID: "tenant-explicit", Action: "EXPLICIT", EntityType: "Doc", EntityID: "D10", PrevHash: "seed-hash"}); err != nil {
			t.Fatalf("Record explicit PrevHash: %v", err)
		}

		resA := audit.VerifyChainV2(store.EventsByTenant("tenant-a"), "")
		if !resA.Valid || resA.Checked != 4 {
			t.Fatalf("tenant-a V2 chain invalid across restart: %+v", resA)
		}
		resB := audit.VerifyChainV2(store.EventsByTenant("tenant-b"), "")
		if !resB.Valid || resB.Checked != 4 {
			t.Fatalf("tenant-b V2 chain invalid across restart: %+v", resB)
		}

		// Legacy V1 mode via NewRecorder
		v1Store := audit.NewMemoryStore()
		v1Rec, err := audit.NewRecorder(v1Store, audit.WithHashVersion(audit.HashVersionV1))
		if err != nil {
			t.Fatalf("NewRecorder V1: %v", err)
		}
		defer v1Rec.Close()
		if err := v1Rec.Record(ctx, audit.Event{Action: "V1_1", EntityType: "Order", EntityID: "1"}); err != nil {
			t.Fatalf("Record V1 1: %v", err)
		}
		if err := v1Rec.Record(ctx, audit.Event{Action: "V1_2", EntityType: "Order", EntityID: "2"}); err != nil {
			t.Fatalf("Record V1 2: %v", err)
		}
		if res := audit.VerifyChain(v1Store.Events(), ""); !res.Valid || res.Checked != 2 {
			t.Fatalf("V1 chain via NewRecorder failed: %+v", res)
		}
	})

	t.Run("error paths: LastHash failure, ComputeHashV2 error, Append failure does not corrupt chain, canceled ctx", func(t *testing.T) {
		ctx := context.Background()

		// LastHash failure
		fStore := &failingAuditStore{inner: audit.NewMemoryStore(), lastHashErr: errors.New("tail lookup failed")}
		rec, _ := audit.NewRecorder(fStore, audit.WithHashVersion(audit.HashVersionV2))
		defer rec.Close()
		if err := rec.Record(ctx, audit.Event{Action: "X"}); err == nil || !strings.Contains(err.Error(), "failed to load tail hash") {
			t.Fatalf("expected tail hash error, got %v", err)
		}

		// Unmarshalable event fails ComputeHashV2
		fStore.lastHashErr = nil
		if err := rec.Record(ctx, audit.Event{Action: "BAD", BeforeState: map[string]any{"ch": make(chan int)}}); err == nil {
			t.Fatalf("expected ComputeHashV2 error")
		}

		// Append failure does NOT advance lastHash
		if err := rec.Record(ctx, audit.Event{Action: "OK_1"}); err != nil {
			t.Fatalf("OK_1: %v", err)
		}
		fStore.appendErr = errors.New("disk full")
		if err := rec.Record(ctx, audit.Event{Action: "FAIL_2"}); err == nil || !strings.Contains(err.Error(), "failed to append event") {
			t.Fatalf("expected append error, got %v", err)
		}
		fStore.appendErr = nil
		if err := rec.Record(ctx, audit.Event{Action: "OK_3"}); err != nil {
			t.Fatalf("OK_3: %v", err)
		}
		if res := audit.VerifyChainV2(fStore.inner.Events(), ""); !res.Valid || res.Checked != 2 {
			t.Fatalf("expected intact 2-event V2 chain after failed Append, got %+v", res)
		}

		// Context canceled while chainSem is held deterministically hits <-ctx.Done()
		holdCh := make(chan struct{})
		enteredCh := make(chan struct{})
		fStore.appendHook = func(ctx context.Context, ev audit.Event) {
			if ev.Action == "HOLD_LOCK" {
				close(enteredCh)
				<-holdCh
			}
		}
		doneHold := make(chan error, 1)
		go func() {
			doneHold <- rec.Record(ctx, audit.Event{Action: "HOLD_LOCK"})
		}()
		<-enteredCh
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if err := rec.Record(canceledCtx, audit.Event{Action: "CANCEL"}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		close(holdCh)
		if err := <-doneHold; err != nil {
			t.Fatalf("HOLD_LOCK failed: %v", err)
		}
	})
}

type stubChainLockerStore struct {
	*audit.MemoryStore
	lockEnabled bool
	lockCalls   int
}

func (s *stubChainLockerStore) LockTenant(ctx context.Context, tenantID string, fn func(tx audit.Store) error) (bool, error) {
	s.lockCalls++
	if !s.lockEnabled {
		return false, nil
	}
	return true, fn(s.MemoryStore)
}

func TestRecorder_PoCHardening_VersionOrderingTenantIsolation(t *testing.T) {
	ctx := context.Background()

	t.Run("WithHashVersion fails closed on unsupported version", func(t *testing.T) {
		store := audit.NewMemoryStore()
		if _, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersion(99))); !errors.Is(err, audit.ErrUnsupportedHashVersion) {
			t.Fatalf("expected ErrUnsupportedHashVersion for HashVersion(99), got %v", err)
		}
	})

	t.Run("V1 recorder unconditionally overwrites stale v2 metadata tag", func(t *testing.T) {
		store := audit.NewMemoryStore()
		rec, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV1))
		if err != nil {
			t.Fatalf("NewRecorder v1: %v", err)
		}
		defer rec.Close()

		ev := audit.Event{
			TenantID: "t-v1",
			Action:   "LEGACY_OP",
			Metadata: map[string]string{audit.MetadataHashVersionKey: "v2"},
		}
		if err := rec.Record(ctx, ev); err != nil {
			t.Fatalf("Record v1: %v", err)
		}
		stored := store.EventsByTenant("t-v1")
		if len(stored) != 1 || stored[0].Metadata[audit.MetadataHashVersionKey] != "v1" {
			t.Fatalf("expected hash_version overwritten to v1, got %+v", stored)
		}
		if res := audit.VerifyChainAcrossEpochs(stored, ""); !res.Valid || res.FinalVersion != audit.HashVersionV1 {
			t.Fatalf("VerifyChainAcrossEpochs failed on V1 event with stale v2 input tag: %+v", res)
		}
	})

	t.Run("rapid burst same-microsecond events maintain strict (CreatedAt, ID) ordering", func(t *testing.T) {
		store := audit.NewMemoryStore()
		rec, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		defer rec.Close()

		fixedTS := time.Date(2026, 12, 19, 15, 0, 0, 123456000, time.UTC)
		// Mix: rapid same-timestamp random UUIDv4s, UUIDv7s, and an out-of-order earlier timestamp
		for i := range 25 {
			ev := audit.Event{
				ID:        uuid.New(), // random UUIDv4 to stress tie-breaking
				TenantID:  "burst-tenant",
				Action:    fmt.Sprintf("BURST_%d", i),
				CreatedAt: fixedTS,
			}
			if i == 10 {
				ev.CreatedAt = fixedTS.Add(-5 * time.Second) // earlier clock skew
			}
			if err := rec.Record(ctx, ev); err != nil {
				t.Fatalf("Record %d: %v", i, err)
			}
		}

		stored := store.EventsByTenant("burst-tenant")
		if len(stored) != 25 {
			t.Fatalf("expected 25 events, got %d", len(stored))
		}
		// Simulate SQL ORDER BY created_at ASC, id ASC
		sorted := append([]audit.Event(nil), stored...)
		slices.SortFunc(sorted, func(a, b audit.Event) int {
			if c := cmp.Compare(a.CreatedAt.UnixNano(), b.CreatedAt.UnixNano()); c != 0 {
				return c
			}
			return bytes.Compare(a.ID[:], b.ID[:])
		})
		for i := 1; i < len(sorted); i++ {
			prev, cur := sorted[i-1], sorted[i]
			if cur.CreatedAt.Before(prev.CreatedAt) || (cur.CreatedAt.Equal(prev.CreatedAt) && bytes.Compare(cur.ID[:], prev.ID[:]) <= 0) {
				t.Fatalf("non-monotonic (CreatedAt, ID) at %d: prev=(%v,%s) cur=(%v,%s)", i, prev.CreatedAt, prev.ID, cur.CreatedAt, cur.ID)
			}
		}
		if res := audit.VerifyChainAcrossEpochs(sorted, ""); !res.Valid || res.Checked != 25 {
			t.Fatalf("SQL-sorted burst chain failed verification: %+v", res)
		}
	})

	t.Run("per-tenant semaphore eliminates cross-tenant head-of-line blocking and explicit PrevHash does not hijack tail cache", func(t *testing.T) {
		holdA := make(chan struct{})
		enteredA := make(chan struct{})
		fStore := &failingAuditStore{
			inner: audit.NewMemoryStore(),
			appendHook: func(_ context.Context, ev audit.Event) {
				if ev.TenantID == "slow-tenant-a" && ev.Action == "HOLD_A" {
					close(enteredA)
					<-holdA
				}
			},
		}
		rec, err := audit.NewRecorder(fStore, audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		defer rec.Close()

		doneA := make(chan error, 1)
		go func() {
			doneA <- rec.Record(ctx, audit.Event{TenantID: "slow-tenant-a", Action: "HOLD_A"})
		}()
		<-enteredA

		// Tenant B must complete immediately while Tenant A is blocked inside Append!
		bCtx, bCancel := context.WithTimeout(ctx, 2*time.Second)
		defer bCancel()
		if err := rec.Record(bCtx, audit.Event{TenantID: "fast-tenant-b", Action: "FAST_B_1"}); err != nil {
			t.Fatalf("Tenant B was blocked by Tenant A: %v", err)
		}
		// Explicit PrevHash on Tenant B must NOT overwrite Tenant B's live tail cache!
		if err := rec.Record(bCtx, audit.Event{TenantID: "fast-tenant-b", Action: "DETACHED", PrevHash: "external-seed"}); err != nil {
			t.Fatalf("Record detached: %v", err)
		}
		if err := rec.Record(bCtx, audit.Event{TenantID: "fast-tenant-b", Action: "FAST_B_2"}); err != nil {
			t.Fatalf("Record FAST_B_2: %v", err)
		}

		close(holdA)
		if err := <-doneA; err != nil {
			t.Fatalf("HOLD_A failed: %v", err)
		}

		bEvents := fStore.inner.EventsByTenant("fast-tenant-b")
		if len(bEvents) != 3 {
			t.Fatalf("expected 3 events for tenant B, got %d", len(bEvents))
		}
		// FAST_B_2 must link directly to FAST_B_1 (NOT DETACHED)!
		if res := audit.VerifyChainV2([]audit.Event{bEvents[0], bEvents[2]}, ""); !res.Valid {
			t.Fatalf("explicit PrevHash hijacked tenant tail cache: %+v", res)
		}
	})

	t.Run("optional ChainLocker capability interface (locked=true and locked=false)", func(t *testing.T) {
		lockedStore := &stubChainLockerStore{MemoryStore: audit.NewMemoryStore(), lockEnabled: true}
		rec1, err := audit.NewRecorder(lockedStore, audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder locked: %v", err)
		}
		defer rec1.Close()
		if err := rec1.Record(ctx, audit.Event{TenantID: "t-lock", Action: "OP1"}); err != nil {
			t.Fatalf("Record locked 1: %v", err)
		}
		if err := rec1.Record(ctx, audit.Event{TenantID: "t-lock", Action: "OP2"}); err != nil {
			t.Fatalf("Record locked 2: %v", err)
		}
		if lockedStore.lockCalls != 2 {
			t.Fatalf("expected 2 LockTenant calls, got %d", lockedStore.lockCalls)
		}
		if res := audit.VerifyChainV2(lockedStore.EventsByTenant("t-lock"), ""); !res.Valid || res.Checked != 2 {
			t.Fatalf("locked chain invalid: %+v", res)
		}

		unlockedStore := &stubChainLockerStore{MemoryStore: audit.NewMemoryStore(), lockEnabled: false}
		rec2, err := audit.NewRecorder(unlockedStore, audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder unlocked: %v", err)
		}
		defer rec2.Close()
		if err := rec2.Record(ctx, audit.Event{TenantID: "t-unlock", Action: "OP1"}); err != nil {
			t.Fatalf("Record unlocked: %v", err)
		}
		if unlockedStore.lockCalls != 1 {
			t.Fatalf("expected 1 LockTenant probe, got %d", unlockedStore.lockCalls)
		}
	})
}

type commitFailLockerStore struct {
	*audit.MemoryStore
	failCommit bool
	tailErr    error
}

func (s *commitFailLockerStore) LastTail(ctx context.Context, tenantID string) (audit.TailState, error) {
	if s.tailErr != nil {
		return audit.TailState{}, s.tailErr
	}
	return s.MemoryStore.LastTail(ctx, tenantID)
}

func (s *commitFailLockerStore) LockTenant(ctx context.Context, tenantID string, fn func(tx audit.Store) error) (bool, error) {
	// Stage into an isolated copy when simulating commit failure/rollback
	if s.failCommit {
		staged := audit.NewMemoryStore()
		for _, ev := range s.Events() {
			_ = staged.Append(ctx, ev)
		}
		if err := fn(staged); err != nil {
			return true, err
		}
		return true, errors.New("simulated tx commit failure")
	}
	return true, fn(s)
}

type uniquePrevHashStore struct {
	inner *audit.MemoryStore
}

func (u *uniquePrevHashStore) Append(ctx context.Context, ev audit.Event) error {
	// Simulate MongoDB/PG partial unique (tenant_id, prev_hash) index rejecting stale prev_hash.
	for _, existing := range u.inner.EventsByTenant(ev.TenantID) {
		prevExisting, _ := audit.ResolveEventHashes(existing)
		prevNew, _ := audit.ResolveEventHashes(ev)
		if prevExisting == prevNew {
			return errors.New("duplicate (tenant_id, prev_hash) conflict")
		}
	}
	return u.inner.Append(ctx, ev)
}

func (u *uniquePrevHashStore) LastHash(ctx context.Context, tenantID string) (string, error) {
	return u.inner.LastHash(ctx, tenantID)
}

func TestRecorder_CacheInvalidationAndPreCommitSafety(t *testing.T) {
	ctx := context.Background()

	t.Run("non-ChainLocker store Append conflict invalidates tail cache (no permanent lockout)", func(t *testing.T) {
		backing := audit.NewMemoryStore()
		store := &uniquePrevHashStore{inner: backing}

		rec1, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder 1: %v", err)
		}
		defer rec1.Close()
		rec2, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder 2: %v", err)
		}
		defer rec2.Close()

		// Pod 1 writes genesis event -> caches H1
		if err := rec1.Record(ctx, audit.Event{TenantID: "t-lockout", Action: "E1"}); err != nil {
			t.Fatalf("rec1 E1: %v", err)
		}
		// Pod 2 cold-loads H1 and writes E2 -> DB tail is now H2
		if err := rec2.Record(ctx, audit.Event{TenantID: "t-lockout", Action: "E2"}); err != nil {
			t.Fatalf("rec2 E2: %v", err)
		}
		// Pod 1 attempts E3 with stale cached H1 -> rejected by unique (tenant_id, prev_hash) index
		if err := rec1.Record(ctx, audit.Event{TenantID: "t-lockout", Action: "E3_CONFLICT"}); err == nil {
			t.Fatalf("expected unique prev_hash conflict on stale cached tail")
		}
		// Pod 1 MUST have invalidated st.loaded/st.lastHash so the very next write reloads H2 and succeeds!
		if err := rec1.Record(ctx, audit.Event{TenantID: "t-lockout", Action: "E3_RETRY"}); err != nil {
			t.Fatalf("Pod 1 permanently locked out after Append conflict: %v", err)
		}

		events := backing.EventsByTenant("t-lockout")
		if len(events) != 3 {
			t.Fatalf("expected 3 persisted events, got %d", len(events))
		}
		if res := audit.VerifyChainV2(events, ""); !res.Valid || res.Checked != 3 {
			t.Fatalf("recovered chain invalid: %+v", res)
		}
	})

	t.Run("failed LockTenant commit must not mutate recorder tail state", func(t *testing.T) {
		store := &commitFailLockerStore{MemoryStore: audit.NewMemoryStore()}
		rec, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		defer rec.Close()

		if err := rec.Record(ctx, audit.Event{TenantID: "t-commit", Action: "COMMITTED_1"}); err != nil {
			t.Fatalf("COMMITTED_1: %v", err)
		}

		// Trigger LastTail error branch inside LockTenant
		store.tailErr = errors.New("tail lookup timeout")
		if err := rec.Record(ctx, audit.Event{TenantID: "t-commit", Action: "TAIL_ERR"}); err == nil {
			t.Fatalf("expected LastTail error")
		}
		store.tailErr = nil

		// Trigger post-Append Commit failure (transaction rolls back)
		store.failCommit = true
		if err := rec.Record(ctx, audit.Event{TenantID: "t-commit", Action: "ROLLED_BACK_2"}); err == nil {
			t.Fatalf("expected commit failure")
		}
		store.failCommit = false

		// Subsequent record must link to COMMITTED_1 cleanly
		if err := rec.Record(ctx, audit.Event{TenantID: "t-commit", Action: "COMMITTED_3"}); err != nil {
			t.Fatalf("COMMITTED_3: %v", err)
		}

		events := store.EventsByTenant("t-commit")
		if len(events) != 2 {
			t.Fatalf("expected 2 committed events, got %d", len(events))
		}
		if res := audit.VerifyChainV2(events, ""); !res.Valid || res.Checked != 2 {
			t.Fatalf("chain broken after rolled-back commit: %+v", res)
		}
	})

	t.Run("cold-start recorder clamps skewed clock against persisted LastTail coordinates", func(t *testing.T) {
		backing := audit.NewMemoryStore()
		rec1, _ := audit.NewRecorder(backing, audit.WithHashVersion(audit.HashVersionV2))
		defer rec1.Close()

		ahead := time.Date(2026, 12, 21, 15, 0, 30, 0, time.UTC)
		if err := rec1.Record(ctx, audit.Event{
			ID:        uuid.MustParse("019b4100-0000-7000-8000-000000000050"),
			TenantID:  "t-skew",
			Action:    "AHEAD_1",
			CreatedAt: ahead,
		}); err != nil {
			t.Fatalf("AHEAD_1: %v", err)
		}

		// Cold-start recorder 2 with clock 30s behind persisted tail
		rec2, _ := audit.NewRecorder(backing, audit.WithHashVersion(audit.HashVersionV2))
		defer rec2.Close()
		if err := rec2.Record(ctx, audit.Event{
			ID:        uuid.MustParse("019b4000-0000-7000-8000-000000000001"),
			TenantID:  "t-skew",
			Action:    "BEHIND_2",
			CreatedAt: ahead.Add(-30 * time.Second),
		}); err != nil {
			t.Fatalf("BEHIND_2: %v", err)
		}

		events := backing.EventsByTenant("t-skew")
		if len(events) != 2 {
			t.Fatalf("expected 2 events, got %d", len(events))
		}
		if !events[1].CreatedAt.After(events[0].CreatedAt) {
			t.Fatalf("expected skewed event CreatedAt (%v) strictly after persisted tail (%v)", events[1].CreatedAt, events[0].CreatedAt)
		}
		if res := audit.VerifyChainV2(events, ""); !res.Valid || res.Checked != 2 {
			t.Fatalf("skewed chain invalid: %+v", res)
		}
	})

	t.Run("ChainLocker returning locked=false with error fails closed without unlocked fallback", func(t *testing.T) {
		backing := audit.NewMemoryStore()
		failLockErr := errors.New("lock acquire failed before fn")
		store := &unlockedErrLockerStore{MemoryStore: backing, lockErr: failLockErr}
		rec, err := audit.NewRecorder(store, audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		defer rec.Close()

		if err := rec.Record(ctx, audit.Event{TenantID: "t-fail-lock", Action: "SHOULD_NOT_APPEND"}); !errors.Is(err, failLockErr) {
			t.Fatalf("expected failLockErr, got %v", err)
		}
		if got := backing.EventsByTenant("t-fail-lock"); len(got) != 0 {
			t.Fatalf("unlocked fallback illegally appended %d event(s) after LockTenant error", len(got))
		}
	})
}

type unlockedErrLockerStore struct {
	*audit.MemoryStore
	lockErr error
}

func (s *unlockedErrLockerStore) LockTenant(context.Context, string, func(tx audit.Store) error) (bool, error) {
	return false, s.lockErr
}
