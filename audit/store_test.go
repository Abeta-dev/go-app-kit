package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type stubPGRow struct {
	val string
	err error
}

func (r stubPGRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) > 0 {
		if ptr, ok := dest[0].(*string); ok {
			*ptr = r.val
		}
	}
	return nil
}

type queryableMockDB struct {
	mockDBOperator
	tailVal string
	tailErr error
	queries int
}

func (q *queryableMockDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	q.mu.Lock()
	q.queries++
	val, err := q.tailVal, q.tailErr
	q.mu.Unlock()
	return stubPGRow{val: val, err: err}
}

func TestPGRecorder_ChainCorruptionPrevention_And_ColdTailLoad(t *testing.T) {
	t.Run("failed DB exec never advances lastHash", func(t *testing.T) {
		var mu sync.Mutex
		failSecond := true
		mockDB := &mockDBOperator{}
		mockDB.execHook = func(ctx context.Context, sql string, args []any) {
			mu.Lock()
			defer mu.Unlock()
			if len(args) > 6 && args[6] == "FAIL_ME" && failSecond {
				mockDB.mu.Lock()
				mockDB.execErr = errors.New("transient pg error")
				mockDB.mu.Unlock()
				return
			}
			mockDB.mu.Lock()
			mockDB.execErr = nil
			mockDB.mu.Unlock()
		}

		rec, err := audit.NewPGRecorder(audit.Config{DB: mockDB})
		if err != nil {
			t.Fatalf("NewPGRecorder: %v", err)
		}
		defer rec.Close()

		ctx := context.Background()
		if err := rec.Record(ctx, audit.Event{Action: "EVT_1", EntityType: "Inv", EntityID: "1"}); err != nil {
			t.Fatalf("Record 1: %v", err)
		}
		if err := rec.Record(ctx, audit.Event{Action: "FAIL_ME", EntityType: "Inv", EntityID: "2"}); err == nil {
			t.Fatalf("expected error for FAIL_ME")
		}
		failSecond = false
		if err := rec.Record(ctx, audit.Event{Action: "EVT_3", EntityType: "Inv", EntityID: "3"}); err != nil {
			t.Fatalf("Record 3: %v", err)
		}

		mockDB.mu.Lock()
		args1 := mockDB.executedArgs[0]
		args3 := mockDB.executedArgs[1]
		mockDB.mu.Unlock()

		var meta1, meta3 map[string]string
		_ = json.Unmarshal(args1[13].([]byte), &meta1)
		_ = json.Unmarshal(args3[13].([]byte), &meta3)

		if meta3["prev_hash"] != meta1["hash"] {
			t.Fatalf("chain corrupted after failed insert: evt3 prev_hash=%q, want evt1 hash=%q", meta3["prev_hash"], meta1["hash"])
		}
	})

	t.Run("cold start loads tail hash via QueryRow and handles ErrNoRows/error", func(t *testing.T) {
		qdb := &queryableMockDB{tailVal: "existing-tail-hash"}
		rec, err := audit.NewPGRecorder(audit.Config{DB: qdb})
		if err != nil {
			t.Fatalf("NewPGRecorder: %v", err)
		}
		defer rec.Close()

		if err := rec.Record(context.Background(), audit.Event{Action: "COLD_1", EntityType: "Inv", EntityID: "1"}); err != nil {
			t.Fatalf("Record: %v", err)
		}
		if err := rec.Record(context.Background(), audit.Event{Action: "COLD_2", EntityType: "Inv", EntityID: "2"}); err != nil {
			t.Fatalf("Record 2: %v", err)
		}
		if err := rec.Record(context.Background(), audit.Event{Action: "EXPLICIT_PREV", EntityType: "Inv", EntityID: "3", PrevHash: "caller-prev-hash"}); err != nil {
			t.Fatalf("Record explicit prev: %v", err)
		}

		var meta1 map[string]string
		_ = json.Unmarshal(qdb.executedArgs[0][13].([]byte), &meta1)
		if meta1["prev_hash"] != "existing-tail-hash" {
			t.Fatalf("expected prev_hash from DB tail, got %q", meta1["prev_hash"])
		}
		if qdb.queries != 1 {
			t.Fatalf("expected tail query once on cold start, got %d", qdb.queries)
		}

		// pgx.ErrNoRows starts cleanly from genesis ""
		emptyDB := &queryableMockDB{tailErr: pgx.ErrNoRows}
		emptyRec, _ := audit.NewPGRecorder(audit.Config{DB: emptyDB})
		defer emptyRec.Close()
		if err := emptyRec.Record(context.Background(), audit.Event{Action: "GENESIS", EntityType: "Inv", EntityID: "1"}); err != nil {
			t.Fatalf("genesis Record: %v", err)
		}
		var emptyMeta map[string]string
		_ = json.Unmarshal(emptyDB.executedArgs[0][13].([]byte), &emptyMeta)
		if emptyMeta["prev_hash"] != "" {
			t.Fatalf("expected empty prev_hash on ErrNoRows, got %q", emptyMeta["prev_hash"])
		}

		// QueryRow error surfaces cleanly
		errDB := &queryableMockDB{tailErr: errors.New("tail query failed")}
		errRec, _ := audit.NewPGRecorder(audit.Config{DB: errDB})
		defer errRec.Close()
		if err := errRec.Record(context.Background(), audit.Event{Action: "ERR", EntityType: "Inv", EntityID: "1"}); err == nil || !strings.Contains(err.Error(), "failed to load tail audit hash") {
			t.Fatalf("expected load tail hash error, got %v", err)
		}

		// Context canceled while chainSem is held deterministically hits <-ctx.Done()
		holdCh := make(chan struct{})
		enteredCh := make(chan struct{})
		holdDB := &queryableMockDB{tailErr: pgx.ErrNoRows}
		holdDB.execHook = func(ctx context.Context, sql string, args []any) {
			if len(args) > 6 && args[6] == "HOLD_LOCK" {
				close(enteredCh)
				<-holdCh
			}
		}
		holdRec, _ := audit.NewPGRecorder(audit.Config{DB: holdDB})
		defer holdRec.Close()
		doneHold := make(chan error, 1)
		go func() {
			doneHold <- holdRec.Record(context.Background(), audit.Event{Action: "HOLD_LOCK", EntityType: "Inv", EntityID: "1"})
		}()
		<-enteredCh
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := holdRec.Record(canceledCtx, audit.Event{Action: "CANCELED", EntityType: "Inv", EntityID: "2"}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		close(holdCh)
		if err := <-doneHold; err != nil {
			t.Fatalf("HOLD_LOCK failed: %v", err)
		}
	})
}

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

		// When TenantID is empty (global chain), metadata["tenant_id"] is preserved as user metadata
		globalEv := audit.Event{
			ID:         uuid.New(),
			Action:     "GLOBAL_OP",
			EntityType: "Sys",
			EntityID:   "1",
			Metadata:   map[string]string{"tenant_id": "origin-note"},
			CreatedAt:  baseTime,
		}
		globalHash, err := audit.ComputeHashV2("", globalEv)
		if err != nil {
			t.Fatalf("ComputeHashV2 global: %v", err)
		}
		globalEv.Hash = globalHash
		globalEv.Metadata = map[string]string{"tenant_id": "tampered-note"}
		if res := audit.VerifyChainV2([]audit.Event{globalEv}, ""); res.Valid || !errors.Is(res.Err, audit.ErrHashMismatch) {
			t.Fatalf("expected ErrHashMismatch when tampering metadata tenant_id on unscoped event, got %+v", res)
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
		asyncRec, err := audit.NewRecorder(store, audit.WithWorkers(2), audit.WithQueueSize(16))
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
		rec, _ := audit.NewRecorder(fStore)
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
