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

func TestLeaseZeroNowSubMillisecondTTLAndServerTimePoC(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 900_000, time.UTC) // .000900s -> truncates to .000s in BSON

	// 1) Sub-millisecond TTL (100us) must round up to +1ms so BSON millisecond truncation
	// never stores expires_at <= now.
	var gotUpdate any
	f := &fakeColl{update: func(_, u any, _ bool) (int64, error) { gotUpdate = u; return 1, nil }}
	sClock := newLeaseStore(f, WithLeaseClock(func() time.Time { return now }))
	ok, err := sClock.TryAcquire(ctx, "job", "node", time.Time{}, 100*time.Microsecond)
	if err != nil || !ok {
		t.Fatalf("zero now with custom clock: %v %v", ok, err)
	}
	exp := gotUpdate.(bson.D)[0].Value.(bson.D)[1].Value.(time.Time)
	if !exp.After(now.Truncate(time.Millisecond)) {
		t.Fatalf("sub-ms TTL must round up past BSON ms boundary: now=%v exp=%v", now, exp)
	}

	// 2) Zero now without custom clock uses MongoDB server $$NOW + $dateAdd (2-step safe path).
	calls := 0
	var stepFilters []bson.D
	var stepUpserts []bool
	fServer := &fakeColl{update: func(fl, u any, up bool) (int64, error) {
		calls++
		stepFilters = append(stepFilters, fl.(bson.D))
		stepUpserts = append(stepUpserts, up)
		gotUpdate = u
		if calls == 1 {
			return 0, nil // no expired doc; fall through to step 2 insert
		}
		return 1, nil
	}}
	sServer := newLeaseStore(fServer)
	if ok, err := sServer.TryAcquire(ctx, "job", "node", time.Time{}, time.Minute); err != nil || !ok || calls != 2 {
		t.Fatalf("server-time fresh acquire: ok=%v err=%v calls=%d", ok, err, calls)
	}
	if stepUpserts[0] || !stepUpserts[1] {
		t.Fatalf("step 1 must be upsert=false ($expr safe) and step 2 upsert=true: %v", stepUpserts)
	}
	if _, isPipeline := gotUpdate.(bson.A); !isPipeline {
		t.Fatalf("server-time acquire must use aggregation pipeline: %T", gotUpdate)
	}

	// Step 1 reclaim hit returns (true, nil) in 1 call.
	calls = 0
	fServer.update = func(_, _ any, _ bool) (int64, error) { calls++; return 1, nil }
	if ok, err := sServer.TryAcquire(ctx, "job", "node", time.Time{}, time.Minute); err != nil || !ok || calls != 1 {
		t.Fatalf("server-time reclaim hit: ok=%v err=%v calls=%d", ok, err, calls)
	}
	// Step 1 driver error propagates.
	fServer.update = func(_, _ any, _ bool) (int64, error) { return 0, errBoom }
	if ok, err := sServer.TryAcquire(ctx, "job", "node", time.Time{}, time.Minute); ok || !errors.Is(err, errBoom) {
		t.Fatalf("server-time step 1 err: ok=%v err=%v", ok, err)
	}
	// Step 2 E11000 yields (false, nil).
	calls = 0
	fServer.update = func(_, _ any, _ bool) (int64, error) {
		calls++
		if calls == 1 {
			return 0, nil
		}
		return 0, dupKeyErr()
	}
	if ok, err := sServer.TryAcquire(ctx, "job", "other", time.Time{}, time.Minute); ok || err != nil {
		t.Fatalf("server-time held lease must yield (false,nil): ok=%v err=%v", ok, err)
	}
	// Step 2 non-dup error propagates.
	calls = 0
	fServer.update = func(_, _ any, _ bool) (int64, error) {
		calls++
		if calls == 1 {
			return 0, nil
		}
		return 0, errBoom
	}
	if ok, err := sServer.TryAcquire(ctx, "job", "other", time.Time{}, time.Minute); ok || !errors.Is(err, errBoom) {
		t.Fatalf("server-time step 2 err: ok=%v err=%v", ok, err)
	}

	// Server-time Renew uses $expr/$$NOW and $dateAdd pipeline.
	var renewFilter bson.D
	var renewUpdate any
	fServer.update = func(fl, u any, _ bool) (int64, error) {
		renewFilter, renewUpdate = fl.(bson.D), u
		return 1, nil
	}
	if ok, err := sServer.Renew(ctx, "job", "node", time.Minute); err != nil || !ok {
		t.Fatalf("server-time renew: ok=%v err=%v", ok, err)
	}
	if len(renewFilter) != 4 || renewFilter[3].Key != "$expr" {
		t.Fatalf("server-time renew must compare against $$NOW: %v", renewFilter)
	}
	if _, isPipeline := renewUpdate.(bson.A); !isPipeline {
		t.Fatalf("server-time renew must use $dateAdd pipeline: %T", renewUpdate)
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

func TestLeaseUsesServerClock(t *testing.T) {
	if !newLeaseStore(&fakeColl{}).UsesServerClock() {
		t.Fatal("store without WithLeaseClock must report server-clock leases")
	}
	if newLeaseStore(&fakeColl{}, WithLeaseClock(time.Now)).UsesServerClock() {
		t.Fatal("store with an explicit clock must not report server-clock leases")
	}
}
