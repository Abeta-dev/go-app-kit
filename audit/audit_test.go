package audit_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
)

func TestValidateTableName(t *testing.T) {
	validNames := []string{
		"audit_logs",
		"tenant_audit_records",
		"_private_audit",
		"public.audit_logs",
		"compliance_schema.audit_events_2026",
	}
	for _, name := range validNames {
		if err := audit.ValidateTableName(name); err != nil {
			t.Fatalf("expected valid table name %q, got %v", name, err)
		}
	}

	invalidNames := []string{
		"audit_logs; DROP TABLE users; --",
		"audit logs",
		"123_audit",
		"audit-table",
		"schema.table.extra",
		"audit(id, action)",
		"table--comment",
		"schema..table",
		"table'name",
		"table\"name",
	}
	for _, bad := range invalidNames {
		if err := audit.ValidateTableName(bad); !errors.Is(err, audit.ErrInvalidTableName) {
			t.Fatalf("expected ErrInvalidTableName for %q, got %v", bad, err)
		}
	}
}

func TestComputeDiff(t *testing.T) {
	before := map[string]any{
		"status": "DRAFT",
		"amount": 100.0,
		"tags":   "billing",
	}
	after := map[string]any{
		"status": "ISSUED",
		"amount": 100.0,
		"notes":  "urgent",
	}

	diff := audit.ComputeDiff(before, after)
	if len(diff) != 3 {
		t.Fatalf("expected 3 diff entries, got %d", len(diff))
	}
	if statusDiff, ok := diff["status"]; !ok || statusDiff.Old != "DRAFT" || statusDiff.New != "ISSUED" {
		t.Fatalf("unexpected status diff: %+v", statusDiff)
	}
	if notesDiff, ok := diff["notes"]; !ok || notesDiff.Old != nil || notesDiff.New != "urgent" {
		t.Fatalf("unexpected notes diff: %+v", notesDiff)
	}
	if tagsDiff, ok := diff["tags"]; !ok || tagsDiff.Old != "billing" || tagsDiff.New != nil {
		t.Fatalf("unexpected tags diff: %+v", tagsDiff)
	}
	if _, ok := diff["amount"]; ok {
		t.Fatalf("unchanged field 'amount' should not be in diff")
	}
}

func TestNewEvent_WithContext(t *testing.T) {
	actor := audit.Actor{
		ID:        "usr-100",
		Email:     "finance@abeta.dev",
		Role:      "FinanceManager",
		IPAddress: "192.168.1.10",
		UserAgent: "Mozilla/5.0",
	}

	ctx := audit.ContextWithActor(context.Background(), actor)
	ctx = audit.WithComment(ctx, "Approved per board approval #42")

	retrievedActor, ok := audit.ActorFromContext(ctx)
	if !ok || retrievedActor.ID != actor.ID {
		t.Fatalf("ActorFromContext failed: %+v", retrievedActor)
	}

	event := audit.NewEvent(ctx, "APPROVE_INVOICE", "Invoice", "INV-2026-001",
		map[string]any{"status": "PENDING"},
		map[string]any{"status": "APPROVED"},
	)
	if event.Action != "APPROVE_INVOICE" || event.EntityType != "Invoice" || event.EntityID != "INV-2026-001" {
		t.Fatalf("unexpected event fields: %+v", event)
	}
	if event.Actor.ID != actor.ID || event.Actor.Email != actor.Email {
		t.Fatalf("unexpected actor: %+v", event.Actor)
	}
	if event.Comment != "Approved per board approval #42" {
		t.Fatalf("unexpected comment: %s", event.Comment)
	}
	if len(event.Diff) != 1 {
		t.Fatalf("expected 1 diff field, got %d", len(event.Diff))
	}
}

func TestWithComment_And_Comment(t *testing.T) {
	var nilCtx context.Context
	if got := audit.Comment(nilCtx); got != "" {
		t.Fatalf("expected empty comment for nil context, got %q", got)
	}
	if got := audit.Comment(context.Background()); got != "" {
		t.Fatalf("expected empty comment when not set, got %q", got)
	}
	ctx := audit.WithComment(context.Background(), "first comment")
	if got := audit.Comment(ctx); got != "first comment" {
		t.Fatalf("expected 'first comment', got %q", got)
	}
	ctx2 := audit.WithComment(ctx, "second comment")
	if got := audit.Comment(ctx2); got != "second comment" {
		t.Fatalf("expected 'second comment', got %q", got)
	}
}

func TestRecorder_QueueFullPolicies_And_Concurrency(t *testing.T) {
	silent := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("PolicyFallbackSync persists synchronously and honors fallback timeout", func(t *testing.T) {
		blockCh := make(chan struct{})
		entered := make(chan struct{})
		var once sync.Once
		defer once.Do(func() { close(blockCh) })

		store := &failingAuditStore{
			inner: audit.NewMemoryStore(),
			appendHook: func(ctx context.Context, ev audit.Event) {
				if ev.Action == "BLOCKING_EVT" {
					select {
					case <-entered:
					default:
						close(entered)
					}
					<-blockCh
				}
				if ev.Action == "SLOW_FALLBACK" {
					select {
					case <-time.After(100 * time.Millisecond):
					case <-ctx.Done():
					}
				}
			},
		}

		rec, err := audit.NewRecorder(store,
			audit.WithWorkers(1),
			audit.WithQueueSize(1),
			audit.WithLogger(silent),
			audit.WithQueueFullPolicy(audit.PolicyFallbackSync),
			audit.WithRecorderSyncFallbackTimeout(10*time.Millisecond),
			audit.WithHashVersion(audit.HashVersionV2),
		)
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		defer rec.Close()

		_ = rec.RecordAsync(audit.Event{Action: "BLOCKING_EVT"})
		<-entered
		_ = rec.RecordAsync(audit.Event{Action: "QUEUED_EVT"})

		err = rec.RecordAsync(audit.Event{Action: "SLOW_FALLBACK"})
		if err == nil || (!errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "context deadline exceeded")) {
			t.Fatalf("expected fallback deadline exceeded, got %v", err)
		}
		once.Do(func() { close(blockCh) })
	})

	t.Run("PolicyFallbackSync succeeds when worker unblocks", func(t *testing.T) {
		blockCh := make(chan struct{})
		entered := make(chan struct{})
		store := &failingAuditStore{
			inner: audit.NewMemoryStore(),
			appendHook: func(ctx context.Context, ev audit.Event) {
				if ev.Action == "BLOCKING_EVT" {
					close(entered)
					<-blockCh
				}
			},
		}
		rec, err := audit.NewRecorder(store,
			audit.WithWorkers(1),
			audit.WithQueueSize(1),
			audit.WithLogger(silent),
			audit.WithQueueFullPolicy(audit.PolicyFallbackSync),
			audit.WithHashVersion(audit.HashVersionV2),
		)
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		_ = rec.RecordAsync(audit.Event{Action: "BLOCKING_EVT"})
		<-entered
		_ = rec.RecordAsync(audit.Event{Action: "QUEUED_EVT"})
		go func() {
			time.Sleep(15 * time.Millisecond)
			close(blockCh)
		}()
		if err := rec.RecordAsync(audit.Event{Action: "FALLBACK_SYNC_LOG"}); err != nil {
			t.Fatalf("expected PolicyFallbackSync success, got %v", err)
		}
		rec.Close()
		if len(store.inner.Events()) != 3 {
			t.Fatalf("expected 3 events persisted, got %d", len(store.inner.Events()))
		}
	})

	t.Run("PolicyDrop returns ErrQueueFull and PolicyBlock waits", func(t *testing.T) {
		blockCh := make(chan struct{})
		entered := make(chan struct{})
		store := &failingAuditStore{
			inner: audit.NewMemoryStore(),
			appendHook: func(ctx context.Context, ev audit.Event) {
				if ev.Action == "BLOCKING_EVT" {
					close(entered)
					<-blockCh
				}
			},
		}
		dropRec, err := audit.NewRecorder(store,
			audit.WithWorkers(1),
			audit.WithQueueSize(1),
			audit.WithLogger(silent),
			audit.WithQueueFullPolicy(audit.PolicyDrop),
			audit.WithHashVersion(audit.HashVersionV2),
		)
		if err != nil {
			t.Fatalf("NewRecorder drop: %v", err)
		}
		_ = dropRec.RecordAsync(audit.Event{Action: "BLOCKING_EVT"})
		<-entered
		_ = dropRec.RecordAsync(audit.Event{Action: "QUEUED_EVT"})
		if err := dropRec.RecordAsync(audit.Event{Action: "DROP_LOG"}); err == nil {
			t.Fatalf("expected error from PolicyDrop")
		}
		close(blockCh)
		dropRec.Close()

		blockCh2 := make(chan struct{})
		entered2 := make(chan struct{})
		store2 := &failingAuditStore{
			inner: audit.NewMemoryStore(),
			appendHook: func(ctx context.Context, ev audit.Event) {
				if ev.Action == "BLOCKING_EVT" {
					close(entered2)
					<-blockCh2
				}
			},
		}
		blockRec, err := audit.NewRecorder(store2,
			audit.WithWorkers(1),
			audit.WithQueueSize(1),
			audit.WithLogger(silent),
			audit.WithQueueFullPolicy(audit.PolicyBlock),
			audit.WithHashVersion(audit.HashVersionV2),
		)
		if err != nil {
			t.Fatalf("NewRecorder block: %v", err)
		}
		_ = blockRec.RecordAsync(audit.Event{Action: "BLOCKING_EVT"})
		<-entered2
		_ = blockRec.RecordAsync(audit.Event{Action: "QUEUED_EVT"})
		go func() {
			time.Sleep(25 * time.Millisecond)
			close(blockCh2)
		}()
		if err := blockRec.RecordAsync(audit.Event{Action: "UNBLOCKED_EVT"}); err != nil {
			t.Fatalf("expected PolicyBlock success, got %v", err)
		}
		blockRec.Close()
	})

	t.Run("async error logging, concurrent linearity, and stopped pool", func(t *testing.T) {
		failStore := &failingAuditStore{inner: audit.NewMemoryStore(), appendErr: errors.New("async write error")}
		failRec, _ := audit.NewRecorder(failStore, audit.WithWorkers(1), audit.WithQueueSize(4), audit.WithLogger(silent), audit.WithHashVersion(audit.HashVersionV2))
		_ = failRec.RecordAsync(audit.Event{Action: "ASYNC_FAIL"})
		failRec.Close()

		store := audit.NewMemoryStore()
		rec, err := audit.NewRecorder(store, audit.WithWorkers(4), audit.WithQueueSize(64), audit.WithLogger(silent), audit.WithHashVersion(audit.HashVersionV2))
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		const totalEvents = 30
		var wg sync.WaitGroup
		for i := 0; i < totalEvents; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				evt := audit.NewEvent(context.Background(), fmt.Sprintf("ACTION_%d", idx), "Invoice", fmt.Sprintf("INV-%d", idx), nil, nil)
				if idx%2 == 0 {
					if err := rec.Record(context.Background(), evt); err != nil {
						t.Errorf("Record failed: %v", err)
					}
				} else {
					if err := rec.RecordAsync(evt); err != nil {
						t.Errorf("RecordAsync failed: %v", err)
					}
				}
			}(i)
		}
		wg.Wait()
		rec.Close()

		if err := rec.RecordAsync(audit.Event{Action: "AFTER_CLOSE"}); err == nil {
			t.Fatalf("expected error from RecordAsync after Close()")
		}
		if res := audit.VerifyChainV2(store.Events(), ""); !res.Valid || res.Checked != totalEvents {
			t.Fatalf("expected linear %d-event V2 chain, got %+v", totalEvents, res)
		}
	})
}
