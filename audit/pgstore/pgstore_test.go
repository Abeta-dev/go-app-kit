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

	// Rehydrate directly from executed SQL args and verify with audit.VerifyChainV2
	rehydrated := make([]audit.Event, 0, len(db.executedArgs))
	for _, args := range db.executedArgs {
		var before, after map[string]any
		var diff map[string]audit.FieldDiff
		var meta map[string]string
		_ = json.Unmarshal(args[9].([]byte), &before)
		_ = json.Unmarshal(args[10].([]byte), &after)
		_ = json.Unmarshal(args[11].([]byte), &diff)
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
