package mongo

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
)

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

func TestAuditAppend(t *testing.T) {
	var got auditDoc
	f := &fakeColl{insert: func(doc any) error { got = doc.(auditDoc); return nil }}
	s := newAuditStore(f)
	ev := sampleAuditEvent(t)
	if err := s.Append(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if got.ID != ev.ID.String() || got.TenantID != "t1" || got.Hash != "h" || got.PrevHash != "p" ||
		got.ActorID != "u1" || got.CreatedAtUs != ev.CreatedAt.UnixMicro() {
		t.Fatalf("doc: %+v", got)
	}
	var round audit.Event
	if err := json.Unmarshal([]byte(got.Event), &round); err != nil || !round.CreatedAt.Equal(ev.CreatedAt) {
		t.Fatalf("envelope must round-trip with microsecond precision: %v %v", round.CreatedAt, err)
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

func TestAuditLastHash(t *testing.T) {
	f := &fakeColl{}
	s := newAuditStore(f)
	ctx := context.Background()
	if h, err := s.LastHash(ctx, "t"); h != "" || err != nil {
		t.Fatalf("empty chain: %q %v", h, err)
	}
	f.onFindOne = func(filter any, sort bson.D, out any) (bool, error) {
		if filter.(bson.D)[0].Value != "t" || sort[0].Value != -1 {
			t.Fatalf("tail query: %v %v", filter, sort)
		}
		out.(*auditDoc).Hash = "tail"
		return true, nil
	}
	if h, err := s.LastHash(ctx, "t"); h != "tail" || err != nil {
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
	f := &fakeColl{onFind: func(_ any, sort bson.D, limit int64, out any) error {
		if sort[0].Value != 1 || limit != 7 {
			t.Fatalf("list query: %v %d", sort, limit)
		}
		*(out.(*[]auditDoc)) = []auditDoc{{ID: ev.ID.String(), Event: string(raw)}}
		return nil
	}}
	s := newAuditStore(f)
	got, err := s.ListByTenant(context.Background(), "t1", 7)
	if err != nil || len(got) != 1 || got[0].ID != ev.ID {
		t.Fatalf("list: %v %v", got, err)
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
