package mongo

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

// fakeColl is a scripted collection used to unit-test store logic without a server.
type fakeColl struct {
	insert          func(doc any) error
	update          func(filter, update any, upsert bool) (int64, error)
	onFindOne       func(filter any, sort bson.D, out any) (bool, error)
	fau             func(filter, update any, sort bson.D, out any) (bool, error)
	fauUpsert       func(filter, update any, out any) (bool, error)
	fad             func(filter any, out any) (bool, error)
	del             func(filter any) (int64, error)
	delMany         func(filter any) (int64, error)
	onFind          func(filter any, sort bson.D, limit int64, out any) error
	onCreateIndexes func(specs []indexSpec) error
}

func (f *fakeColl) insertOne(_ context.Context, doc any) error {
	if f.insert == nil {
		return nil
	}
	return f.insert(doc)
}

func (f *fakeColl) updateOne(_ context.Context, filter, update any, upsert bool) (int64, error) {
	if f.update == nil {
		return 1, nil
	}
	return f.update(filter, update, upsert)
}

func (f *fakeColl) findOne(_ context.Context, filter any, sort bson.D, out any) (bool, error) {
	if f.onFindOne == nil {
		return false, nil
	}
	return f.onFindOne(filter, sort, out)
}

func (f *fakeColl) findOneAndUpdate(_ context.Context, filter, update any, sort bson.D, out any) (bool, error) {
	if f.fau == nil {
		return false, nil
	}
	return f.fau(filter, update, sort, out)
}

func (f *fakeColl) findOneAndUpsert(_ context.Context, filter, update any, out any) (bool, error) {
	if f.fauUpsert == nil {
		return false, nil
	}
	return f.fauUpsert(filter, update, out)
}

func (f *fakeColl) findOneAndDelete(_ context.Context, filter any, out any) (bool, error) {
	if f.fad == nil {
		return false, nil
	}
	return f.fad(filter, out)
}

func (f *fakeColl) createIndexes(_ context.Context, specs []indexSpec) error {
	if f.onCreateIndexes == nil {
		return nil
	}
	return f.onCreateIndexes(specs)
}

func (f *fakeColl) deleteOne(_ context.Context, filter any) (int64, error) {
	if f.del == nil {
		return 1, nil
	}
	return f.del(filter)
}

func (f *fakeColl) deleteMany(_ context.Context, filter any) (int64, error) {
	if f.delMany == nil {
		return 1, nil
	}
	return f.delMany(filter)
}

func (f *fakeColl) find(_ context.Context, filter any, sort bson.D, limit int64, out any) error {
	if f.onFind == nil {
		return nil
	}
	return f.onFind(filter, sort, limit, out)
}

var errBoom = errors.New("boom")

func dupKeyErr() error {
	return mdb.WriteException{WriteErrors: mdb.WriteErrors{{Code: 11000, Message: "E11000 duplicate key"}}}
}

func canceledCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestNilCollectionRejected(t *testing.T) {
	if _, err := NewLeaseStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("lease: %v", err)
	}
	if _, err := NewOutboxStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("outbox: %v", err)
	}
	if _, err := NewAuditStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("audit: %v", err)
	}
	if _, err := NewIdempotencyStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("idempotency: %v", err)
	}
	if _, err := NewRevocationStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("revocation: %v", err)
	}
	if _, err := NewRuntimeSettingsStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("runtime settings: %v", err)
	}
	if _, err := NewOAuthStateStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("oauth state: %v", err)
	}
	if _, err := NewCacheEpochStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("cache epoch: %v", err)
	}
	if _, err := NewPushDeviceStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("push devices: %v", err)
	}
	if _, err := NewIdempotencyStore(&mdb.Collection{}, WithIdempotencyLockTTL(-1)); !errors.Is(err, ErrInvalidTTL) {
		t.Fatalf("idempotency negative lock ttl: %v", err)
	}
	if _, err := NewFeatureFlagStore(nil, nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("flags: %v", err)
	}
	coll := &mdb.Collection{}
	if _, err := NewFeatureFlagStore(coll, nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("overrides: %v", err)
	}
	if _, err := NewLeaseStore(coll); err != nil {
		t.Fatalf("lease non-nil: %v", err)
	}
	if _, err := NewOutboxStore(coll); err != nil {
		t.Fatalf("outbox non-nil: %v", err)
	}
	if _, err := NewAuditStore(coll); err != nil {
		t.Fatalf("audit non-nil: %v", err)
	}
	if _, err := NewFeatureFlagStore(coll, coll); err != nil {
		t.Fatalf("flags non-nil: %v", err)
	}
	if _, err := NewRevocationStore(coll); err != nil {
		t.Fatalf("revocation non-nil: %v", err)
	}
	if _, err := NewRuntimeSettingsStore(coll); err != nil {
		t.Fatalf("runtime settings non-nil: %v", err)
	}
	if _, err := NewOAuthStateStore(coll); err != nil {
		t.Fatalf("oauth state non-nil: %v", err)
	}
	if _, err := NewCacheEpochStore(coll); err != nil {
		t.Fatalf("cache epoch non-nil: %v", err)
	}
	if _, err := NewPushDeviceStore(coll); err != nil {
		t.Fatalf("push devices non-nil: %v", err)
	}
	ctx := context.Background()
	for name, fn := range map[string]func() error{
		"lease":        func() error { return EnsureLeaseIndexes(ctx, nil) },
		"outbox":       func() error { return EnsureOutboxIndexes(ctx, nil) },
		"audit":        func() error { return EnsureAuditIndexes(ctx, nil) },
		"idempotency":  func() error { return EnsureIdempotencyIndexes(ctx, nil) },
		"flags":        func() error { return EnsureFeatureFlagIndexes(ctx, nil) },
		"revocation":   func() error { return EnsureRevocationIndexes(ctx, nil) },
		"oauthstate":   func() error { return EnsureOAuthStateIndexes(ctx, nil) },
		"push_devices": func() error { return EnsurePushDeviceIndexes(ctx, nil) },
	} {
		if err := fn(); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("%s indexes: %v", name, err)
		}
	}
}

func TestIsDuplicateKeyAndIsNotFound(t *testing.T) {
	dupCases := []error{
		dupKeyErr(),
		mdb.WriteException{WriteErrors: mdb.WriteErrors{{Code: 11001, Message: "duplicate key on update"}}},
		mdb.WriteException{WriteErrors: mdb.WriteErrors{{Code: 12582, Message: "duplicate key"}}},
		mdb.BulkWriteException{WriteErrors: []mdb.BulkWriteError{{WriteError: mdb.WriteError{Code: 11000}}}},
		mdb.BulkWriteException{WriteErrors: []mdb.BulkWriteError{{WriteError: mdb.WriteError{Code: 11001}}}},
		mdb.CommandError{Code: 11000, Message: "E11000"},
		mdb.CommandError{Code: 11001, Message: "E11001"},
		mdb.CommandError{Code: 12582, Message: "E12582"},
	}
	for _, err := range dupCases {
		if !IsDuplicateKey(err) || !IsDuplicateKey(fmt.Errorf("wrap: %w", err)) {
			t.Fatalf("expected IsDuplicateKey(true) for %T (%v)", err, err)
		}
	}
	if IsDuplicateKey(nil) || IsDuplicateKey(errBoom) || IsDuplicateKey(mdb.CommandError{Code: 13, Message: "Unauthorized"}) {
		t.Fatal("non-duplicate errors must return false from IsDuplicateKey")
	}
	if IsNotFound(nil) || IsNotFound(errBoom) || !IsNotFound(mdb.ErrNoDocuments) || !IsNotFound(fmt.Errorf("wrap: %w", mdb.ErrNoDocuments)) {
		t.Fatal("not-found classification is wrong")
	}
}

func TestFoundOrErr(t *testing.T) {
	if ok, err := foundOrErr(nil); !ok || err != nil {
		t.Fatal("nil err must be found")
	}
	if ok, err := foundOrErr(mdb.ErrNoDocuments); ok || err != nil {
		t.Fatal("ErrNoDocuments must be not-found without error")
	}
	if ok, err := foundOrErr(errBoom); ok || !errors.Is(err, errBoom) {
		t.Fatal("other errors must propagate")
	}
}

func TestIndexSpecModel(t *testing.T) {
	ttl := int32(30)
	m := indexSpec{
		Keys:          bson.D{{Key: "a", Value: 1}},
		Unique:        true,
		TTLSeconds:    &ttl,
		PartialFilter: bson.D{{Key: "b", Value: 1}},
	}.model()
	if m.Options == nil {
		t.Fatal("options must be set")
	}
	plain := indexSpec{Keys: bson.D{{Key: "a", Value: 1}}}.model()
	if plain.Options == nil {
		t.Fatal("options builder must always be present")
	}
}

func TestAddTTLNoOverflow(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 0, 0, 500_000, time.UTC)
	got := addTTL(base, time.Duration(math.MaxInt64))
	if !got.After(base) {
		t.Fatalf("addTTL(MaxInt64) must remain strictly in the future, got %v <= %v", got, base)
	}
	subMs := addTTL(base, 100*time.Microsecond)
	wantSubMs := base.Truncate(time.Millisecond).Add(time.Millisecond)
	if !subMs.Equal(wantSubMs) {
		t.Fatalf("addTTL sub-ms = %v, want %v", subMs, wantSubMs)
	}
}
