package mongo

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/idempotency"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func testIdem(t *testing.T, f *fakeColl, opts ...IdempotencyOption) *IdempotencyStore {
	t.Helper()
	s, err := newIdempotencyStore(f, append([]IdempotencyOption{WithIdempotencyClock(func() time.Time { return fixedNow })}, opts...)...)
	if err != nil {
		t.Fatalf("newIdempotencyStore: %v", err)
	}
	return s
}

func TestIdempotencyDefaultTTLsAndNegativeRejected(t *testing.T) {
	s, err := newIdempotencyStore(&fakeColl{}, nil, WithIdempotencyLockTTL(0), WithIdempotencyResponseTTL(0), WithIdempotencyClock(nil))
	if err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if s.lockTTL != DefaultLockTTL || s.responseTTL != DefaultResponseTTL || s.now != nil {
		t.Fatalf("unsafe defaults: lock=%v resp=%v customClock=%v", s.lockTTL, s.responseTTL, s.now != nil)
	}
	if _, err := newIdempotencyStore(&fakeColl{}, WithIdempotencyLockTTL(-time.Second)); !errors.Is(err, ErrInvalidTTL) {
		t.Fatalf("negative lock TTL must fail: %v", err)
	}
	if _, err := newIdempotencyStore(&fakeColl{}, WithIdempotencyResponseTTL(-time.Second)); !errors.Is(err, ErrInvalidTTL) {
		t.Fatalf("negative response TTL must fail: %v", err)
	}
}

func TestIdempotencyRejectsBlankKeys(t *testing.T) {
	s := testIdem(t, &fakeColl{})
	ctx := context.Background()
	for _, blank := range []string{"", " ", "\t\n "} {
		if _, _, err := s.Lock(ctx, blank); !errors.Is(err, ErrEmptyKey) {
			t.Fatalf("Lock(%q) must return ErrEmptyKey: %v", blank, err)
		}
		if err := s.Save(ctx, blank, idempotency.Response{StatusCode: 200}); !errors.Is(err, ErrEmptyKey) {
			t.Fatalf("Save(%q) must return ErrEmptyKey: %v", blank, err)
		}
		if err := s.Unlock(ctx, blank); !errors.Is(err, ErrEmptyKey) {
			t.Fatalf("Unlock(%q) must return ErrEmptyKey: %v", blank, err)
		}
		if err := s.Delete(ctx, blank); !errors.Is(err, ErrEmptyKey) {
			t.Fatalf("Delete(%q) must return ErrEmptyKey: %v", blank, err)
		}
	}
}

func TestIdempotencyLockFreshKey(t *testing.T) {
	var got idempotencyDoc
	f := &fakeColl{insert: func(doc any) error { got = doc.(idempotencyDoc); return nil }}
	s := testIdem(t, f, WithIdempotencyLockTTL(time.Minute), nil, WithIdempotencyClock(nil))
	exists, rec, err := s.Lock(context.Background(), " k ")
	if exists || rec != nil || err != nil {
		t.Fatalf("fresh lock: %v %v %v", exists, rec, err)
	}
	if got.Key != "k" || got.Status != string(idempotency.StatusInProgress) || got.ExpiresAt == nil || !got.ExpiresAt.Equal(fixedNow.Add(time.Minute)) {
		t.Fatalf("doc: %+v", got)
	}

	// Default TTL (30s) must always set expires_at so crashed workers cannot deadlock forever.
	s = testIdem(t, f)
	if _, _, err := s.Lock(context.Background(), "k"); err != nil || got.ExpiresAt == nil || !got.ExpiresAt.Equal(fixedNow.Add(DefaultLockTTL)) {
		t.Fatalf("default lock TTL must set expiry: err=%v doc=%+v", err, got)
	}
	f.insert = func(any) error { return errBoom }
	if _, _, err := s.Lock(context.Background(), "k"); !errors.Is(err, errBoom) {
		t.Fatalf("insert err: %v", err)
	}
	if _, _, err := s.Lock(canceledCtx(), "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}

func TestIdempotencyLockExistingKeyAndNoRawKeyLeak(t *testing.T) {
	f := &fakeColl{insert: func(any) error { return dupKeyErr() }}
	s := testIdem(t, f)
	ctx := context.Background()

	f.onFindOne = func(_ any, _ bson.D, out any) (bool, error) {
		*(out.(*idempotencyDoc)) = idempotencyDoc{
			Key:    "k",
			Status: "COMPLETED",
			Response: &responseDoc{
				StatusCode: 201,
				Body:       []byte("x"),
				Headers:    []headerKV{{Name: "$X-Custom", Values: []string{"b"}}},
			},
		}
		return true, nil
	}
	exists, rec, err := s.Lock(ctx, "k")
	if err != nil || !exists || rec.Status != idempotency.StatusCompleted || rec.Response.StatusCode != 201 ||
		string(rec.Response.Body) != "x" || len(rec.Response.Headers["$X-Custom"]) != 1 {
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

	// Record vanished on every attempt: returns ErrIdempotencyContended without leaking raw key.
	const sensitiveKey = "tenant-secret-payment-key-999"
	f.onFindOne = func(any, bson.D, any) (bool, error) { return false, nil }
	_, _, err = s.Lock(ctx, sensitiveKey)
	if !errors.Is(err, ErrIdempotencyContended) {
		t.Fatalf("persistent vanishing record must return ErrIdempotencyContended: %v", err)
	}
	if strings.Contains(err.Error(), sensitiveKey) {
		t.Fatalf("contention error must not leak raw caller key: %v", err)
	}
}

func TestIdempotencyTakeOver(t *testing.T) {
	var update bson.D
	f := &fakeColl{insert: func(any) error { return dupKeyErr() }}
	f.fau = func(_, u any, _ bson.D, _ any) (bool, error) {
		update = u.(bson.D)
		return true, nil
	}
	s := testIdem(t, f, WithIdempotencyLockTTL(time.Minute))
	exists, rec, err := s.Lock(context.Background(), "k")
	if exists || rec != nil || err != nil {
		t.Fatalf("takeover: %v %v %v", exists, rec, err)
	}
	if len(update[0].Value.(bson.D)) != 3 || len(update[1].Value.(bson.D)) != 1 {
		t.Fatalf("takeover must set status/updated_at/expires_at and unset response: %v", update)
	}

	f.fau = func(_, _ any, _ bson.D, _ any) (bool, error) { return false, errBoom }
	if _, _, err := s.Lock(context.Background(), "k"); !errors.Is(err, errBoom) {
		t.Fatalf("takeover err: %v", err)
	}
}

func TestIdempotencySaveFencedHeadersAndServerTime(t *testing.T) {
	var gotFilter bson.D
	var gotUpdate any
	var gotUpsert bool
	matched := int64(1)
	f := &fakeColl{update: func(fl, u any, up bool) (int64, error) {
		gotFilter, gotUpdate, gotUpsert = fl.(bson.D), u, up
		return matched, nil
	}}
	ctx := context.Background()
	resp := idempotency.Response{
		StatusCode: 200,
		Body:       []byte("ok"),
		Headers:    map[string][]string{"$X-Dollar": {"1"}, "a.dotted": {"2"}},
	}

	// Custom clock Save: fenced to status=IN_PROGRESS, upsert=false, headers encoded as []headerKV.
	s := testIdem(t, f, WithIdempotencyResponseTTL(time.Hour))
	if err := s.Save(ctx, "k", resp); err != nil {
		t.Fatalf("save: %v", err)
	}
	if gotUpsert || len(gotFilter) != 2 || gotFilter[1].Key != "status" || gotFilter[1].Value != string(idempotency.StatusInProgress) {
		t.Fatalf("Save must be fenced to IN_PROGRESS with upsert=false: filter=%v upsert=%v", gotFilter, gotUpsert)
	}
	setDoc := gotUpdate.(bson.D)[0].Value.(bson.D)
	storedResp := setDoc[1].Value.(responseDoc)
	if len(storedResp.Headers) != 2 || storedResp.Headers[0].Name != "$X-Dollar" || storedResp.Headers[1].Name != "a.dotted" {
		t.Fatalf("headers must be sorted []headerKV safe from BSON Error 52: %+v", storedResp.Headers)
	}
	if dec := decodeHeaders(nil); dec != nil {
		t.Fatalf("empty headers must decode to nil: %v", dec)
	}
	if enc := encodeHeaders(nil); enc != nil {
		t.Fatalf("empty headers must encode to nil: %v", enc)
	}

	// Stalled worker Save when key is COMPLETED or deleted -> ErrIdempotencyLockLost.
	matched = 0
	if err := s.Save(ctx, "k", resp); !errors.Is(err, ErrIdempotencyLockLost) {
		t.Fatalf("fenced Save miss must return ErrIdempotencyLockLost: %v", err)
	}
	matched = 1

	// Server-time (no custom clock): Lock, takeOver, and Save use $$NOW + $dateAdd pipelines.
	var lockUpdate, takeOverFilter, takeOverUpdate any
	fServer := &fakeColl{
		update: func(_, u any, _ bool) (int64, error) {
			lockUpdate = u
			return 1, nil
		},
		fau: func(fl, u any, _ bson.D, _ any) (bool, error) {
			takeOverFilter, takeOverUpdate = fl, u
			return true, nil
		},
	}
	sServer, err := newIdempotencyStore(fServer)
	if err != nil {
		t.Fatal(err)
	}
	if exists, _, err := sServer.Lock(ctx, "k"); err != nil || exists {
		t.Fatalf("server lock: %v %v", exists, err)
	}
	if _, ok := lockUpdate.(bson.A); !ok {
		t.Fatalf("server Lock must use aggregation pipeline with $$NOW: %T", lockUpdate)
	}
	fServer.update = func(_, _ any, _ bool) (int64, error) { return 0, dupKeyErr() }
	if exists, _, err := sServer.Lock(ctx, "k"); err != nil || exists {
		t.Fatalf("server takeover: %v %v", exists, err)
	}
	if _, ok := takeOverUpdate.(bson.A); !ok || len(takeOverFilter.(bson.D)) != 3 {
		t.Fatalf("server takeOver must use $expr/$$NOW and pipeline: filter=%v update=%T", takeOverFilter, takeOverUpdate)
	}
	fServer.update = func(_, u any, up bool) (int64, error) {
		gotUpdate, gotUpsert = u, up
		return 1, nil
	}
	if err := sServer.Save(ctx, "k", resp); err != nil {
		t.Fatalf("server Save: %v", err)
	}
	if gotUpsert {
		t.Fatal("server Save must not upsert")
	}
	if _, ok := gotUpdate.(bson.A); !ok {
		t.Fatalf("server Save must use $$NOW pipeline: %T", gotUpdate)
	}

	// Driver error and context cancellation paths for Save/Unlock/Delete.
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
