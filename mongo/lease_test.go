package mongo

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/abeta-dev/go-app-kit/scheduler"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestLeaseValidation(t *testing.T) {
	s := newLeaseStore(&fakeColl{}, nil)
	ctx := context.Background()
	now := time.Now()

	if _, err := s.TryAcquire(canceledCtx(), "job", "n", now, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
	if _, err := s.TryAcquire(ctx, " ", "n", now, time.Second); !errors.Is(err, scheduler.ErrInvalidJobName) {
		t.Fatalf("job: %v", err)
	}
	if _, err := s.TryAcquire(ctx, "job", " ", now, time.Second); !errors.Is(err, scheduler.ErrEmptyNodeID) {
		t.Fatalf("node: %v", err)
	}
	if _, err := s.TryAcquire(ctx, "job", "n", now, 0); !errors.Is(err, scheduler.ErrInvalidLeaseTTL) {
		t.Fatalf("ttl: %v", err)
	}
	if _, err := s.Renew(ctx, "job", "n", -1); !errors.Is(err, scheduler.ErrInvalidLeaseTTL) {
		t.Fatalf("renew ttl: %v", err)
	}
	if err := s.Release(ctx, "", "n"); !errors.Is(err, scheduler.ErrInvalidJobName) {
		t.Fatalf("release: %v", err)
	}
	// Release does not require a TTL.
	if err := s.Release(ctx, "job", "n"); err != nil {
		t.Fatalf("release ok: %v", err)
	}
}

func TestLeaseTryAcquire(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var gotFilter, gotUpdate any
	var gotUpsert bool
	f := &fakeColl{update: func(filter, update any, upsert bool) (int64, error) {
		gotFilter, gotUpdate, gotUpsert = filter, update, upsert
		return 1, nil
	}}
	s := newLeaseStore(f)
	ok, err := s.TryAcquire(context.Background(), " job ", " node ", now, time.Minute)
	if err != nil || !ok {
		t.Fatalf("acquire: %v %v", ok, err)
	}
	if !gotUpsert {
		t.Fatal("acquire must upsert")
	}
	filter := gotFilter.(bson.D)
	if filter[0].Value != "job" {
		t.Fatalf("job must be trimmed: %v", filter)
	}
	set := gotUpdate.(bson.D)[0].Value.(bson.D)
	if set[0].Value != "node" || !set[1].Value.(time.Time).Equal(now.Add(time.Minute)) {
		t.Fatalf("unexpected update %v", set)
	}

	f.update = func(_, _ any, _ bool) (int64, error) { return 0, dupKeyErr() }
	if ok, err := s.TryAcquire(context.Background(), "job", "other", now, time.Minute); ok || err != nil {
		t.Fatalf("held lease must yield (false,nil): %v %v", ok, err)
	}
	f.update = func(_, _ any, _ bool) (int64, error) { return 0, errBoom }
	if ok, err := s.TryAcquire(context.Background(), "job", "n", now, time.Minute); ok || !errors.Is(err, errBoom) {
		t.Fatalf("driver error must propagate: %v %v", ok, err)
	}
}

func TestLeaseRenewAndRelease(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var matched int64 = 1
	var upsert = true
	f := &fakeColl{update: func(_, _ any, u bool) (int64, error) { upsert = u; return matched, nil }}
	s := newLeaseStore(f, WithLeaseClock(func() time.Time { return now }), WithLeaseClock(nil))
	if ok, err := s.Renew(context.Background(), "job", "n", time.Minute); !ok || err != nil || upsert {
		t.Fatalf("renew: %v %v upsert=%v", ok, err, upsert)
	}
	matched = 0
	if ok, err := s.Renew(context.Background(), "job", "n", time.Minute); ok || err != nil {
		t.Fatalf("lost lease must be (false,nil): %v %v", ok, err)
	}
	f.update = func(_, _ any, _ bool) (int64, error) { return 0, errBoom }
	if _, err := s.Renew(context.Background(), "job", "n", time.Minute); !errors.Is(err, errBoom) {
		t.Fatalf("renew err: %v", err)
	}

	var delFilter bson.D
	f.del = func(filter any) (int64, error) { delFilter = filter.(bson.D); return 1, nil }
	if err := s.Release(context.Background(), "job", "n"); err != nil || delFilter[1].Value != "n" {
		t.Fatalf("release: %v %v", err, delFilter)
	}
	f.del = func(any) (int64, error) { return 0, errBoom }
	if err := s.Release(context.Background(), "job", "n"); !errors.Is(err, errBoom) {
		t.Fatalf("release err: %v", err)
	}
}
