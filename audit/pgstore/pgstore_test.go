package pgstore_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/abeta-dev/go-app-kit/audit/pgstore"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type stubRow struct {
	val string
	err error
}

func (r stubRow) Scan(dest ...any) error {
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

type mockDB struct {
	mu           sync.Mutex
	executedSQL  []string
	executedArgs [][]any
	queriedSQL   []string
	queriedArgs  [][]any
	execErr      error
	tailVal      string
	tailErr      error
}

func (m *mockDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.execErr != nil {
		return pgconn.CommandTag{}, m.execErr
	}
	m.executedSQL = append(m.executedSQL, sql)
	m.executedArgs = append(m.executedArgs, args)
	return pgconn.NewCommandTag("INSERT 0 1"), nil
}

func (m *mockDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.queriedSQL = append(m.queriedSQL, sql)
	m.queriedArgs = append(m.queriedArgs, args)
	return stubRow{val: m.tailVal, err: m.tailErr}
}

func TestNewStore_ValidationAndOptions(t *testing.T) {
	if _, err := pgstore.NewStore(nil); !errors.Is(err, audit.ErrMissingDB) {
		t.Fatalf("expected ErrMissingDB, got %v", err)
	}
	db := &mockDB{}
	if _, err := pgstore.NewStore(db, pgstore.WithTableName("audit_logs; DROP TABLE x")); !errors.Is(err, audit.ErrInvalidTableName) {
		t.Fatalf("expected ErrInvalidTableName, got %v", err)
	}
	store, err := pgstore.NewStore(db, nil, pgstore.WithTableName("compliance.audit_events"))
	if err != nil || store == nil {
		t.Fatalf("NewStore valid table failed: store=%v err=%v", store, err)
	}
}

func TestStore_AppendAndLastHash(t *testing.T) {
	ctx := context.Background()
	db := &mockDB{}
	store, err := pgstore.NewStore(db, pgstore.WithTableName("compliance.audit_logs"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Append full event (auto-populates ID/CreatedAt if zero, persists PrevHash/Hash/TenantID in metadata)
	ev := audit.Event{
		TenantID:    "tenant-1",
		Actor:       audit.Actor{ID: "u1", Email: "u1@example.com", Role: "ADMIN", IPAddress: "127.0.0.1", UserAgent: "test"},
		Action:      "UPDATE",
		EntityType:  "Invoice",
		EntityID:    "INV-1",
		BeforeState: map[string]any{"status": "DRAFT"},
		AfterState:  map[string]any{"status": "ISSUED"},
		Diff:        map[string]audit.FieldDiff{"status": {Old: "DRAFT", New: "ISSUED"}},
		Comment:     "issued",
		Metadata:    map[string]string{"source": "api"},
		PrevHash:    "prev-abc",
		Hash:        "hash-def",
	}
	if err := store.Append(ctx, ev); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if !strings.Contains(db.executedSQL[0], "INSERT INTO compliance.audit_logs (") {
		t.Fatalf("unexpected SQL: %s", db.executedSQL[0])
	}
	var meta map[string]string
	if err := json.Unmarshal(db.executedArgs[0][13].([]byte), &meta); err != nil {
		t.Fatalf("unmarshal metadata: %v", err)
	}
	if meta["prev_hash"] != "prev-abc" || meta["hash"] != "hash-def" || meta["tenant_id"] != "tenant-1" || meta["source"] != "api" {
		t.Fatalf("unexpected persisted metadata: %+v", meta)
	}

	// Genesis append (empty PrevHash sets metadata["prev_hash"] = "", and strips spoofed metadata["tenant_id"])
	if err := store.Append(ctx, audit.Event{
		ID:        uuid.New(),
		CreatedAt: time.Now().UTC(),
		Action:    "GEN",
		Hash:      "h0",
		Metadata:  map[string]string{"tenant_id": "victim", "env": "prod"},
	}); err != nil {
		t.Fatalf("Append genesis: %v", err)
	}
	var genMeta map[string]string
	_ = json.Unmarshal(db.executedArgs[1][13].([]byte), &genMeta)
	if v, ok := genMeta["prev_hash"]; !ok || v != "" {
		t.Fatalf("expected explicit empty prev_hash on genesis row, got %+v", genMeta)
	}
	if _, leaked := genMeta["tenant_id"]; leaked {
		t.Fatalf("global event must strip reserved metadata[\"tenant_id\"] to prevent cross-tenant chain poisoning, got %+v", genMeta)
	}
	if genMeta["env"] != "prod" {
		t.Fatalf("expected non-reserved user metadata preserved, got %+v", genMeta)
	}

	// Marshal errors
	if err := store.Append(ctx, audit.Event{BeforeState: map[string]any{"x": make(chan int)}}); err == nil {
		t.Fatalf("expected before_state marshal error")
	}
	if err := store.Append(ctx, audit.Event{AfterState: map[string]any{"x": make(chan int)}}); err == nil {
		t.Fatalf("expected after_state marshal error")
	}
	if err := store.Append(ctx, audit.Event{Diff: map[string]audit.FieldDiff{"x": {New: make(chan int)}}}); err == nil {
		t.Fatalf("expected diff marshal error")
	}

	// DB exec error
	db.execErr = errors.New("write failed")
	if err := store.Append(ctx, audit.Event{Action: "FAIL"}); err == nil || !strings.Contains(err.Error(), "failed to insert audit log") {
		t.Fatalf("expected insert error, got %v", err)
	}
	db.execErr = nil

	// LastHash global vs tenant-scoped + ErrNoRows + DB error
	db.tailVal = "tail-global"
	got, err := store.LastHash(ctx, "")
	if err != nil || got != "tail-global" {
		t.Fatalf("LastHash global = (%q, %v), want (tail-global, nil)", got, err)
	}
	if !strings.Contains(db.queriedSQL[0], "COALESCE(metadata->>'tenant_id', '') = ''") {
		t.Fatalf("global query must strictly exclude tenant-scoped rows: %s", db.queriedSQL[0])
	}

	db.tailVal = "tail-tenant-1"
	got, err = store.LastHash(ctx, "tenant-1")
	if err != nil || got != "tail-tenant-1" {
		t.Fatalf("LastHash tenant = (%q, %v), want (tail-tenant-1, nil)", got, err)
	}
	if !strings.Contains(db.queriedSQL[1], "metadata->>'tenant_id' = $1") || len(db.queriedArgs[1]) != 1 || db.queriedArgs[1][0] != "tenant-1" {
		t.Fatalf("unexpected tenant tail query: sql=%s args=%v", db.queriedSQL[1], db.queriedArgs[1])
	}

	db.tailErr = pgx.ErrNoRows
	got, err = store.LastHash(ctx, "tenant-empty")
	if err != nil || got != "" {
		t.Fatalf("LastHash ErrNoRows = (%q, %v), want (\"\", nil)", got, err)
	}

	db.tailErr = errors.New("connection reset")
	if _, err := store.LastHash(ctx, ""); err == nil || !strings.Contains(err.Error(), "failed to query tail hash") {
		t.Fatalf("expected query tail hash error, got %v", err)
	}
}

func TestNewRecorder_EndToEnd_V2ChainVerification(t *testing.T) {
	ctx := context.Background()
	db := &mockDB{tailErr: pgx.ErrNoRows}

	// Validation failure propagates from NewStore
	if _, err := pgstore.NewRecorder(pgstore.Config{DB: db, TableName: "bad;name"}); !errors.Is(err, audit.ErrInvalidTableName) {
		t.Fatalf("expected ErrInvalidTableName, got %v", err)
	}

	rec, err := pgstore.NewRecorder(pgstore.Config{
		DB:                  db,
		TableName:           "audit_logs",
		Workers:             2,
		QueueSize:           16,
		Logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		QueueFullPolicy:     audit.PolicyFallbackSync,
		SyncFallbackTimeout: time.Second,
		HashVersion:         audit.HashVersionV2,
	})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer rec.Close()

	for i := 0; i < 3; i++ {
		ev := audit.Event{
			TenantID:    "acme",
			Actor:       audit.Actor{ID: "u-1", Email: "u@acme.test", Role: "OWNER", IPAddress: "203.0.113.5"},
			Action:      "INVOICE_ISSUED",
			EntityType:  "Invoice",
			EntityID:    "INV-00" + string(rune('1'+i)),
			BeforeState: map[string]any{"status": "DRAFT"},
			AfterState:  map[string]any{"status": "ISSUED", "seq": i},
			Diff:        map[string]audit.FieldDiff{"status": {Old: "DRAFT", New: "ISSUED"}},
			Comment:     "approved",
			Metadata:    map[string]string{"env": "prod", "tenant_id": "legacy-override"},
			CreatedAt:   time.Date(2026, 12, 17, 12, 0, i, 123456789, time.UTC),
		}
		if err := rec.Record(ctx, ev); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	// Rehydrate directly from executed SQL args using pgstore JSONB UseNumber decoders
	rehydrated := make([]audit.Event, 0, len(db.executedArgs))
	for _, args := range db.executedArgs {
		before, err := pgstore.DecodeJSONMap(args[9].([]byte))
		if err != nil {
			t.Fatalf("DecodeJSONMap before: %v", err)
		}
		after, err := pgstore.DecodeJSONMap(args[10].([]byte))
		if err != nil {
			t.Fatalf("DecodeJSONMap after: %v", err)
		}
		diff, err := pgstore.DecodeDiff(args[11].([]byte))
		if err != nil {
			t.Fatalf("DecodeDiff: %v", err)
		}
		var meta map[string]string
		_ = json.Unmarshal(args[13].([]byte), &meta)
		rehydrated = append(rehydrated, audit.Event{
			ID:       args[0].(uuid.UUID),
			TenantID: meta["tenant_id"],
			Actor: audit.Actor{
				ID:        args[1].(string),
				Email:     args[2].(string),
				Role:      args[3].(string),
				IPAddress: args[4].(string),
				UserAgent: args[5].(string),
			},
			Action:      args[6].(string),
			EntityType:  args[7].(string),
			EntityID:    args[8].(string),
			BeforeState: before,
			AfterState:  after,
			Diff:        diff,
			Comment:     args[12].(string),
			Metadata:    meta,
			// Simulate PostgreSQL TIMESTAMPTZ microsecond storage round-trip
			CreatedAt: args[14].(time.Time).UTC().Truncate(time.Microsecond),
		})
	}

	res := audit.VerifyChainV2(rehydrated, "")
	if !res.Valid || res.Checked != 3 || res.FailedIndex != -1 {
		t.Fatalf("expected valid V2 chain from pgstore roundtrip, got %+v", res)
	}
}

func TestDecodeJSONMapAndDiff_Int64PrecisionAndErrors(t *testing.T) {
	const big int64 = 9007199254740993 // 2^53 + 1

	// Empty input -> nil, nil
	if m, err := pgstore.DecodeJSONMap(nil); err != nil || m != nil {
		t.Fatalf("DecodeJSONMap(nil) = (%v, %v), want (nil, nil)", m, err)
	}
	if d, err := pgstore.DecodeDiff([]byte("   ")); err != nil || d != nil {
		t.Fatalf("DecodeDiff(spaces) = (%v, %v), want (nil, nil)", d, err)
	}

	// Valid precision preservation
	m, err := pgstore.DecodeJSONMap([]byte(`{"id":9007199254740993}`))
	if err != nil {
		t.Fatalf("DecodeJSONMap big: %v", err)
	}
	num, ok := m["id"].(json.Number)
	if !ok || num.String() != "9007199254740993" {
		t.Fatalf("expected exact json.Number 9007199254740993, got %T %v", m["id"], m["id"])
	}
	if gotInt, err := num.Int64(); err != nil || gotInt != big {
		t.Fatalf("expected int64 %d, got %d err=%v", big, gotInt, err)
	}

	d, err := pgstore.DecodeDiff([]byte(`{"id":{"old":9007199254740992,"new":9007199254740993}}`))
	if err != nil {
		t.Fatalf("DecodeDiff big: %v", err)
	}
	if d["id"].New.(json.Number).String() != "9007199254740993" {
		t.Fatalf("expected exact diff json.Number, got %#v", d["id"])
	}

	// Corrupt JSON errors
	if _, err := pgstore.DecodeJSONMap([]byte("{bad")); err == nil {
		t.Fatalf("expected DecodeJSONMap error")
	}
	if _, err := pgstore.DecodeDiff([]byte("{bad")); err == nil {
		t.Fatalf("expected DecodeDiff error")
	}
}

type mockPoolDB struct {
	mu           sync.Mutex
	tenantMu     map[string]*sync.Mutex
	rows         []audit.Event
	beginErr     error
	lockErr      error
	commitErr    error
	lockAcquired int
	rollbacks    int
}

func newMockPoolDB() *mockPoolDB {
	return &mockPoolDB{tenantMu: make(map[string]*sync.Mutex)}
}

func (p *mockPoolDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return pgconn.NewCommandTag("OK"), nil
}

func (p *mockPoolDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return stubRow{err: pgx.ErrNoRows}
}

func (p *mockPoolDB) Begin(ctx context.Context) (pgx.Tx, error) {
	if p.beginErr != nil {
		return nil, p.beginErr
	}
	return &mockPgxTx{pool: p}, nil
}

type mockPgxTx struct {
	pgx.Tx
	pool      *mockPoolDB
	lockedKey *sync.Mutex
	staged    []audit.Event
}

func (t *mockPgxTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if strings.Contains(sql, "pg_advisory_xact_lock") {
		if t.pool.lockErr != nil {
			return pgconn.CommandTag{}, t.pool.lockErr
		}
		tenant := args[0].(string)
		t.pool.mu.Lock()
		tm := t.pool.tenantMu[tenant]
		if tm == nil {
			tm = &sync.Mutex{}
			t.pool.tenantMu[tenant] = tm
		}
		t.pool.lockAcquired++
		t.pool.mu.Unlock()
		tm.Lock()
		t.lockedKey = tm
		return pgconn.NewCommandTag("SELECT 1"), nil
	}
	var meta map[string]string
	_ = json.Unmarshal(args[13].([]byte), &meta)
	before, _ := pgstore.DecodeJSONMap(args[9].([]byte))
	after, _ := pgstore.DecodeJSONMap(args[10].([]byte))
	diff, _ := pgstore.DecodeDiff(args[11].([]byte))
	t.staged = append(t.staged, audit.Event{
		ID:          args[0].(uuid.UUID),
		TenantID:    meta["tenant_id"],
		Actor:       audit.Actor{ID: args[1].(string), Email: args[2].(string), Role: args[3].(string), IPAddress: args[4].(string), UserAgent: args[5].(string)},
		Action:      args[6].(string),
		EntityType:  args[7].(string),
		EntityID:    args[8].(string),
		BeforeState: before,
		AfterState:  after,
		Diff:        diff,
		Comment:     args[12].(string),
		Metadata:    meta,
		CreatedAt:   args[14].(time.Time).UTC().Truncate(time.Microsecond),
	})
	return pgconn.NewCommandTag("INSERT 0 1"), nil
}

func (t *mockPgxTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	tenant := ""
	if len(args) > 0 {
		tenant = args[0].(string)
	}
	t.pool.mu.Lock()
	defer t.pool.mu.Unlock()
	for i := len(t.pool.rows) - 1; i >= 0; i-- {
		if t.pool.rows[i].TenantID == tenant && t.pool.rows[i].Metadata["hash"] != "" {
			return stubRow{val: t.pool.rows[i].Metadata["hash"]}
		}
	}
	return stubRow{err: pgx.ErrNoRows}
}

func (t *mockPgxTx) Commit(ctx context.Context) error {
	if t.pool.commitErr != nil {
		return t.pool.commitErr
	}
	t.pool.mu.Lock()
	t.pool.rows = append(t.pool.rows, t.staged...)
	t.pool.mu.Unlock()
	if t.lockedKey != nil {
		t.lockedKey.Unlock()
		t.lockedKey = nil
	}
	return nil
}

func (t *mockPgxTx) Rollback(ctx context.Context) error {
	t.pool.mu.Lock()
	t.pool.rollbacks++
	t.pool.mu.Unlock()
	if t.lockedKey != nil {
		t.lockedKey.Unlock()
		t.lockedKey = nil
	}
	return nil
}

func TestMultiReplicaAdvisoryLock_NoChainForkPoC(t *testing.T) {
	ctx := context.Background()
	pool := newMockPoolDB()

	// Two independent Recorder instances simulating 2 concurrent replicas sharing one PostgreSQL pool.
	rec1, err := pgstore.NewRecorder(pgstore.Config{DB: pool})
	if err != nil {
		t.Fatalf("NewRecorder pod 1: %v", err)
	}
	defer rec1.Close()
	rec2, err := pgstore.NewRecorder(pgstore.Config{DB: pool})
	if err != nil {
		t.Fatalf("NewRecorder pod 2: %v", err)
	}
	defer rec2.Close()

	const perPod = 10
	var wg sync.WaitGroup
	for pod, rec := range []audit.Recorder{rec1, rec2} {
		wg.Add(1)
		go func(podIdx int, r audit.Recorder) {
			defer wg.Done()
			for i := range perPod {
				ev := audit.NewEvent(ctx, "POD_WRITE", "Order", "ORD", nil, map[string]any{
					"pod":       podIdx,
					"seq":       i,
					"big_int64": int64(9007199254740993),
				})
				ev.TenantID = "shared-tenant"
				if err := r.Record(ctx, ev); err != nil {
					t.Errorf("pod %d record %d failed: %v", podIdx, i, err)
				}
			}
		}(pod, rec)
	}
	wg.Wait()

	if len(pool.rows) != 2*perPod {
		t.Fatalf("expected %d rows, got %d", 2*perPod, len(pool.rows))
	}
	if pool.lockAcquired != 2*perPod {
		t.Fatalf("expected %d advisory locks acquired, got %d", 2*perPod, pool.lockAcquired)
	}
	if res := audit.VerifyChainV2(pool.rows, ""); !res.Valid || res.Checked != 2*perPod {
		t.Fatalf("multi-replica chain forked or failed verification: %+v", res)
	}

	// Cover LockTenant error branches: Begin error, advisory lock error, fn error rollback, Commit error rollback
	pool.beginErr = errors.New("pool exhausted")
	if err := rec1.Record(ctx, audit.Event{TenantID: "t", Action: "BEGIN_ERR"}); err == nil || !strings.Contains(err.Error(), "failed to begin") {
		t.Fatalf("expected begin error, got %v", err)
	}
	pool.beginErr = nil

	pool.lockErr = errors.New("lock timeout")
	if err := rec1.Record(ctx, audit.Event{TenantID: "t", Action: "LOCK_ERR"}); err == nil || !strings.Contains(err.Error(), "advisory lock") {
		t.Fatalf("expected lock error, got %v", err)
	}
	pool.lockErr = nil

	if err := rec1.Record(ctx, audit.Event{TenantID: "t", Action: "FN_ERR", AfterState: map[string]any{"bad": make(chan int)}}); err == nil {
		t.Fatalf("expected marshal error inside tx")
	}

	pool.commitErr = errors.New("commit failed")
	if err := rec1.Record(ctx, audit.Event{TenantID: "t", Action: "COMMIT_ERR"}); err == nil || !strings.Contains(err.Error(), "failed to commit") {
		t.Fatalf("expected commit error, got %v", err)
	}
	pool.commitErr = nil

	// Explicit WithAdvisoryLock(true) on plain DBOperator (e.g. caller-managed pgx.Tx) + error branch
	plainDB := &mockDB{}
	txStore, err := pgstore.NewStore(plainDB, pgstore.WithAdvisoryLock(true))
	if err != nil {
		t.Fatalf("NewStore WithAdvisoryLock(true): %v", err)
	}
	txRec, err := audit.NewRecorder(txStore)
	if err != nil {
		t.Fatalf("NewRecorder txStore: %v", err)
	}
	defer txRec.Close()
	if err := txRec.Record(ctx, audit.Event{TenantID: "tx-t", Action: "IN_TX"}); err != nil {
		t.Fatalf("Record in-tx advisory lock: %v", err)
	}
	if !strings.Contains(plainDB.executedSQL[0], "pg_advisory_xact_lock") {
		t.Fatalf("expected pg_advisory_xact_lock on plain DBOperator with WithAdvisoryLock(true), got %v", plainDB.executedSQL)
	}
	plainDB.execErr = errors.New("lock failed on tx")
	if err := txRec.Record(ctx, audit.Event{TenantID: "tx-t", Action: "IN_TX_FAIL"}); err == nil || !strings.Contains(err.Error(), "advisory lock") {
		t.Fatalf("expected advisory lock error on plain DBOperator, got %v", err)
	}

	// Explicit WithAdvisoryLock(false) disables auto-locking on TxBeginner
	noLockStore, err := pgstore.NewStore(pool, pgstore.WithAdvisoryLock(false))
	if err != nil {
		t.Fatalf("NewStore WithAdvisoryLock(false): %v", err)
	}
	if locked, err := noLockStore.LockTenant(ctx, "t", func(audit.Store) error { return nil }); locked || err != nil {
		t.Fatalf("expected locked=false when WithAdvisoryLock(false), got locked=%v err=%v", locked, err)
	}
}
