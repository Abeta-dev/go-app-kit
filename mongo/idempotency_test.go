package mongo

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/idempotency"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func testIdem(f *fakeColl, opts ...IdempotencyOption) *IdempotencyStore {
	return newIdempotencyStore(f, append([]IdempotencyOption{WithIdempotencyClock(func() time.Time { return fixedNow })}, opts...)...)
}

func TestIdempotencyLockFreshKey(t *testing.T) {
	var got idempotencyDoc
	f := &fakeColl{insert: func(doc any) error { got = doc.(idempotencyDoc); return nil }}
	s := testIdem(f, WithIdempotencyLockTTL(time.Minute), nil, WithIdempotencyClock(nil))
	exists, rec, err := s.Lock(context.Background(), "k")
	if exists || rec != nil || err != nil {
		t.Fatalf("fresh lock: %v %v %v", exists, rec, err)
	}
	if got.Key != "k" || got.Status != string(idempotency.StatusInProgress) || got.ExpiresAt == nil || !got.ExpiresAt.Equal(fixedNow.Add(time.Minute)) {
		t.Fatalf("doc: %+v", got)
	}

	s = testIdem(f)
	if _, _, err := s.Lock(context.Background(), "k"); err != nil || got.ExpiresAt != nil {
		t.Fatalf("no lock TTL must not set expiry: %v %+v", err, got)
	}
	f.insert = func(any) error { return errBoom }
	if _, _, err := s.Lock(context.Background(), "k"); !errors.Is(err, errBoom) {
		t.Fatalf("insert err: %v", err)
	}
	if _, _, err := s.Lock(canceledCtx(), "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}

func TestIdempotencyLockExistingKey(t *testing.T) {
	f := &fakeColl{insert: func(any) error { return dupKeyErr() }}
	s := testIdem(f)
	ctx := context.Background()

	f.onFindOne = func(_ any, _ bson.D, out any) (bool, error) {
		*(out.(*idempotencyDoc)) = idempotencyDoc{Key: "k", Status: "COMPLETED", Response: &responseDoc{StatusCode: 201, Body: []byte("x"), Headers: map[string][]string{"A": {"b"}}}}
		return true, nil
	}
	exists, rec, err := s.Lock(ctx, "k")
	if err != nil || !exists || rec.Status != idempotency.StatusCompleted || rec.Response.StatusCode != 201 || string(rec.Response.Body) != "x" {
		t.Fatalf("replay: %v %+v %v", exists, rec, err)
	}
	f.onFindOne = func(_ any, _ bson.D, out any) (bool, error) {
		*(out.(*idempotencyDoc)) = idempotencyDoc{Key: "k", Status: "IN_PROGRESS"}
		return true, nil
	}
	if exists, rec, _ := s.Lock(ctx, "k"); !exists || rec.Response != nil {
		t.Fatalf("in-progress: %v %+v", exists, rec)
	}

	f.onFindOne = func(any, bson.D, any) (bool, error) { return false, errBoom }
	if _, _, err := s.Lock(ctx, "k"); !errors.Is(err, errBoom) {
		t.Fatalf("read err: %v", err)
	}

	// Record vanished between insert and read on every attempt: contention error.
	f.onFindOne = func(any, bson.D, any) (bool, error) { return false, nil }
	if _, _, err := s.Lock(ctx, "k"); err == nil {
		t.Fatal("persistent vanishing record must report contention")
	}
}

func TestIdempotencyTakeOver(t *testing.T) {
	var update bson.D
	f := &fakeColl{insert: func(any) error { return dupKeyErr() }}
	f.fau = func(filter, u any, _ bson.D, _ any) (bool, error) {
		update = u.(bson.D)
		return true, nil
	}
	s := testIdem(f, WithIdempotencyLockTTL(time.Minute))
	exists, rec, err := s.Lock(context.Background(), "k")
	if exists || rec != nil || err != nil {
		t.Fatalf("takeover: %v %v %v", exists, rec, err)
	}
	if len(update[0].Value.(bson.D)) != 3 || len(update[1].Value.(bson.D)) != 1 {
		t.Fatalf("takeover with TTL sets expires_at: %v", update)
	}

	s = testIdem(f)
	if _, _, err := s.Lock(context.Background(), "k"); err != nil {
		t.Fatal(err)
	}
	if len(update[0].Value.(bson.D)) != 2 || len(update[1].Value.(bson.D)) != 2 {
		t.Fatalf("takeover without TTL unsets expires_at: %v", update)
	}

	f.fau = func(_, _ any, _ bson.D, _ any) (bool, error) { return false, errBoom }
	if _, _, err := s.Lock(context.Background(), "k"); !errors.Is(err, errBoom) {
		t.Fatalf("takeover err: %v", err)
	}
}

func TestIdempotencySaveUnlockDelete(t *testing.T) {
	var update bson.D
	var upsert bool
	f := &fakeColl{update: func(_, u any, up bool) (int64, error) { update, upsert = u.(bson.D), up; return 1, nil }}
	ctx := context.Background()
	resp := idempotency.Response{StatusCode: 200, Body: []byte("ok"), Headers: map[string][]string{"X": {"1"}}}

	s := testIdem(f, WithIdempotencyResponseTTL(time.Hour))
	if err := s.Save(ctx, "k", resp); err != nil || !upsert || len(update) != 1 {
		t.Fatalf("save with TTL: %v %v %v", err, upsert, update)
	}
	s = testIdem(f)
	if err := s.Save(ctx, "k", resp); err != nil || len(update) != 2 {
		t.Fatalf("save without TTL: %v %v", err, update)
	}
	f.update = func(any, any, bool) (int64, error) { return 0, errBoom }
	if err := s.Save(ctx, "k", resp); !errors.Is(err, errBoom) {
		t.Fatalf("save err: %v", err)
	}
	if err := s.Save(canceledCtx(), "k", resp); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}

	var filter bson.D
	f.del = func(fl any) (int64, error) { filter = fl.(bson.D); return 1, nil }
	if err := s.Unlock(ctx, "k"); err != nil || len(filter) != 2 {
		t.Fatalf("unlock must only remove IN_PROGRESS: %v %v", err, filter)
	}
	if err := s.Delete(ctx, "k"); err != nil || len(filter) != 1 {
		t.Fatalf("delete: %v %v", err, filter)
	}
	f.del = func(any) (int64, error) { return 0, errBoom }
	if err := s.Unlock(ctx, "k"); !errors.Is(err, errBoom) {
		t.Fatalf("unlock err: %v", err)
	}
	if err := s.Delete(ctx, "k"); !errors.Is(err, errBoom) {
		t.Fatalf("delete err: %v", err)
	}
	if err := s.Unlock(canceledCtx(), "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
	if err := s.Delete(canceledCtx(), "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}
