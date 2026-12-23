package mongo

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/cacheepoch"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

func TestCacheEpochStoreConstructorAndGuards(t *testing.T) {
	if _, err := NewCacheEpochStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("nil coll: %v", err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store, err := NewCacheEpochStore(&mdb.Collection{}, nil, WithCacheEpochClock(nil), WithCacheEpochClock(func() time.Time { return now }))
	if err != nil || store == nil || !store.now().Equal(now) {
		t.Fatalf("constructor: store=%v err=%v", store, err)
	}
	defaultStore, err := NewCacheEpochStore(&mdb.Collection{})
	if err != nil || defaultStore.now != nil {
		t.Fatalf("default store must use server clock (nil now): err=%v", err)
	}

	ctx := context.Background()
	canceled := canceledCtx()

	for _, s := range []*CacheEpochStore{nil, {}} {
		if _, err := s.BumpGlobal(ctx); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("BumpGlobal guard: %v", err)
		}
		if _, err := s.BumpUser(ctx, "u1"); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("BumpUser guard: %v", err)
		}
		if _, _, err := s.ReadEpochs(ctx, "u1"); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("ReadEpochs guard: %v", err)
		}
	}

	s := newCacheEpochStore(&fakeColl{})
	if _, err := s.BumpGlobal(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("BumpGlobal canceled: %v", err)
	}
	if _, err := s.BumpUser(canceled, "u1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("BumpUser canceled: %v", err)
	}
	if _, _, err := s.ReadEpochs(canceled, "u1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadEpochs canceled: %v", err)
	}

	for _, blank := range []string{"", "   ", "\t\n"} {
		if _, err := s.BumpUser(ctx, blank); !errors.Is(err, ErrEmptyUserID) {
			t.Fatalf("BumpUser blank %q: %v", blank, err)
		}
	}

	for _, invalid := range []string{"u\x001", "u\n1", "u\u202e1"} {
		if _, err := s.BumpUser(ctx, invalid); !errors.Is(err, ErrInvalidUserID) {
			t.Fatalf("BumpUser invalid %q: %v", invalid, err)
		}
		if _, _, err := s.ReadEpochs(ctx, invalid); !errors.Is(err, ErrInvalidUserID) {
			t.Fatalf("ReadEpochs invalid %q: %v", invalid, err)
		}
	}
}

func TestCacheEpochStoreBumpAndRead(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	var (
		gotFilter bson.D
		gotUpdate bson.D
		findFilt  bson.D
		findLimit int64
	)
	f := &fakeColl{
		fauUpsert: func(filter, update any, out any) (bool, error) {
			gotFilter = filter.(bson.D)
			gotUpdate = update.(bson.D)
			*(out.(*cacheEpochDoc)) = cacheEpochDoc{ID: gotFilter[0].Value.(string), Epoch: 7, UpdatedAt: now}
			return true, nil
		},
		onFind: func(filter any, _ bson.D, limit int64, out any) error {
			findFilt = filter.(bson.D)
			findLimit = limit
			*(out.(*[]cacheEpochDoc)) = []cacheEpochDoc{
				{ID: "global", Epoch: 4},
				{ID: "user:u-42", Epoch: 9},
			}
			return nil
		},
	}

	// Default server-clock store uses $currentDate: {updated_at: true}.
	srvStore := newCacheEpochStore(f)
	if ep, err := srvStore.BumpGlobal(ctx); err != nil || ep != 7 || gotUpdate[1].Key != "$currentDate" {
		t.Fatalf("BumpGlobal server clock: ep=%d upd=%+v err=%v", ep, gotUpdate, err)
	}

	// Clock-injected store uses $set: {updated_at: now}.
	s := newCacheEpochStore(f, WithCacheEpochClock(func() time.Time { return now }))

	// BumpGlobal targets _id: "global" with $inc {epoch: 1} and $set {updated_at: now}.
	ep, err := s.BumpGlobal(ctx)
	if err != nil || ep != 7 {
		t.Fatalf("BumpGlobal: ep=%d err=%v", ep, err)
	}
	if gotFilter[0].Key != "_id" || gotFilter[0].Value != "global" {
		t.Fatalf("BumpGlobal filter: %+v", gotFilter)
	}
	if gotUpdate[0].Key != "$inc" || gotUpdate[0].Value.(bson.D)[0].Key != "epoch" || gotUpdate[0].Value.(bson.D)[0].Value != int64(1) {
		t.Fatalf("BumpGlobal $inc: %+v", gotUpdate)
	}
	if gotUpdate[1].Key != "$set" || !gotUpdate[1].Value.(bson.D)[0].Value.(time.Time).Equal(now) {
		t.Fatalf("BumpGlobal $set: %+v", gotUpdate)
	}

	// BumpUser targets _id: "user:" + trimmed userID (even when userID == "global").
	ep, err = s.BumpUser(ctx, " global ")
	if err != nil || ep != 7 || gotFilter[0].Value != "user:global" {
		t.Fatalf("BumpUser: ep=%d filter=%+v err=%v", ep, gotFilter, err)
	}

	// ReadEpochs with userID queries both global and user counters in one query.
	g, u, err := s.ReadEpochs(ctx, " u-42 ")
	if err != nil || g != 4 || u != 9 || findLimit != 2 {
		t.Fatalf("ReadEpochs(u-42): g=%d u=%d limit=%d err=%v", g, u, findLimit, err)
	}
	inVals := findFilt[0].Value.(bson.D)[0].Value.(bson.A)
	if len(inVals) != 2 || inVals[0] != "global" || inVals[1] != "user:u-42" {
		t.Fatalf("ReadEpochs $in: %+v", inVals)
	}

	// ReadEpochs with blank userID queries only global and leaves userEpoch 0.
	f.onFind = func(filter any, _ bson.D, limit int64, out any) error {
		findFilt = filter.(bson.D)
		findLimit = limit
		*(out.(*[]cacheEpochDoc)) = []cacheEpochDoc{{ID: "global", Epoch: 11}}
		return nil
	}
	g, u, err = s.ReadEpochs(ctx, "   ")
	if err != nil || g != 11 || u != 0 || findLimit != 1 {
		t.Fatalf("ReadEpochs(blank): g=%d u=%d limit=%d err=%v", g, u, findLimit, err)
	}

	// Missing documents yield (0, 0, nil); negative epochs clamp safely to 0 on read.
	f.onFind = func(_ any, _ bson.D, _ int64, out any) error {
		*(out.(*[]cacheEpochDoc)) = []cacheEpochDoc{{ID: "global", Epoch: -5}}
		return nil
	}
	if g, u, err := s.ReadEpochs(ctx, "absent"); err != nil || g != 0 || u != 0 {
		t.Fatalf("ReadEpochs negative/absent: g=%d u=%d err=%v", g, u, err)
	}

	// SERVER-14322 E11000 retry succeeds across concurrent first-insert collisions.
	attempts := 0
	f.fauUpsert = func(_, _ any, out any) (bool, error) {
		attempts++
		if attempts < 3 {
			return false, dupKeyErr()
		}
		*(out.(*cacheEpochDoc)) = cacheEpochDoc{ID: "global", Epoch: 1}
		return true, nil
	}
	if ep, err := s.BumpGlobal(ctx); err != nil || ep != 1 || attempts != 3 {
		t.Fatalf("SERVER-14322 retry: ep=%d attempts=%d err=%v", ep, attempts, err)
	}

	// Context cancellation between retries stops immediately.
	retryCtx, cancelRetry := context.WithCancel(ctx)
	cancelAttempts := 0
	f.fauUpsert = func(_, _ any, _ any) (bool, error) {
		cancelAttempts++
		cancelRetry()
		return false, dupKeyErr()
	}
	if _, err := s.BumpGlobal(retryCtx); !errors.Is(err, context.Canceled) || cancelAttempts != 1 {
		t.Fatalf("cancel between retries: err=%v attempts=%d", err, cancelAttempts)
	}

	// Exhausted E11000 retries, unexpected missing/non-positive post-image, and driver errors propagate.
	exhaustAttempts := 0
	f.fauUpsert = func(_, _ any, _ any) (bool, error) {
		exhaustAttempts++
		return false, dupKeyErr()
	}
	if _, err := s.BumpGlobal(ctx); !IsDuplicateKey(err) || exhaustAttempts != defaultUpsertRetryAttempts {
		t.Fatalf("exhausted dupKey: err=%v attempts=%d", err, exhaustAttempts)
	}

	f.fauUpsert = func(_, _ any, _ any) (bool, error) { return false, nil }
	if _, err := s.BumpGlobal(ctx); !errors.Is(err, ErrCorruptCacheEpoch) {
		t.Fatalf("missing post-image from upsert must return ErrCorruptCacheEpoch, got %v", err)
	}

	f.fauUpsert = func(_, _ any, out any) (bool, error) {
		*(out.(*cacheEpochDoc)) = cacheEpochDoc{ID: "global", Epoch: -4}
		return true, nil
	}
	if _, err := s.BumpGlobal(ctx); !errors.Is(err, ErrCorruptCacheEpoch) {
		t.Fatalf("non-positive post-increment epoch must return ErrCorruptCacheEpoch, got %v", err)
	}

	f.fauUpsert = func(_, _ any, _ any) (bool, error) { return false, errBoom }
	if _, err := s.BumpUser(ctx, "u1"); !errors.Is(err, errBoom) {
		t.Fatalf("BumpUser err: %v", err)
	}

	f.onFind = func(any, bson.D, int64, any) error { return errBoom }
	if _, _, err := s.ReadEpochs(ctx, "u1"); !errors.Is(err, errBoom) {
		t.Fatalf("ReadEpochs err: %v", err)
	}
}

type cacheEpochMemFake struct {
	mu   sync.Mutex
	docs map[string]cacheEpochDoc
}

func (m *cacheEpochMemFake) insertOne(context.Context, any) error                     { return nil }
func (m *cacheEpochMemFake) updateOne(context.Context, any, any, bool) (int64, error) { return 0, nil }
func (m *cacheEpochMemFake) findOne(context.Context, any, bson.D, any) (bool, error) {
	return false, nil
}
func (m *cacheEpochMemFake) findOneAndUpdate(context.Context, any, any, bson.D, any) (bool, error) {
	return false, nil
}
func (m *cacheEpochMemFake) findOneAndDelete(context.Context, any, any) (bool, error) {
	return false, nil
}
func (m *cacheEpochMemFake) deleteOne(context.Context, any) (int64, error)    { return 0, nil }
func (m *cacheEpochMemFake) deleteMany(context.Context, any) (int64, error)   { return 0, nil }
func (m *cacheEpochMemFake) createIndexes(context.Context, []indexSpec) error { return nil }

func (m *cacheEpochMemFake) findOneAndUpsert(_ context.Context, filter, update any, out any) (bool, error) {
	id := filter.(bson.D)[0].Value.(string)
	upd := update.(bson.D)
	inc := upd[0].Value.(bson.D)[0].Value.(int64)
	updatedAt := time.Now().UTC()
	if upd[1].Key == "$set" {
		updatedAt = upd[1].Value.(bson.D)[0].Value.(time.Time)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	doc := m.docs[id]
	doc.ID = id
	doc.Epoch += inc
	doc.UpdatedAt = updatedAt
	m.docs[id] = doc
	*(out.(*cacheEpochDoc)) = doc
	return true, nil
}

func (m *cacheEpochMemFake) find(_ context.Context, filter any, _ bson.D, _ int64, out any) error {
	ids := filter.(bson.D)[0].Value.(bson.D)[0].Value.(bson.A)
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]cacheEpochDoc, 0, len(ids))
	for _, rawID := range ids {
		if doc, ok := m.docs[rawID.(string)]; ok {
			res = append(res, doc)
		}
	}
	*(out.(*[]cacheEpochDoc)) = res
	return nil
}

func TestCacheEpochStoreConcurrencyOffline(t *testing.T) {
	mem := &cacheEpochMemFake{docs: make(map[string]cacheEpochDoc)}
	store := newCacheEpochStore(mem)
	ctx := context.Background()

	if g, u, err := store.ReadEpochs(ctx, "u-1"); err != nil || g != 0 || u != 0 {
		t.Fatalf("initial ReadEpochs: g=%d u=%d err=%v", g, u, err)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := store.BumpGlobal(ctx); err != nil {
				t.Errorf("BumpGlobal: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := store.BumpUser(ctx, "u-1"); err != nil {
				t.Errorf("BumpUser: %v", err)
			}
		}()
	}
	wg.Wait()

	if g, u, err := store.ReadEpochs(ctx, "u-1"); err != nil || g != 16 || u != 16 {
		t.Fatalf("after concurrent bumps: g=%d u=%d err=%v", g, u, err)
	}
	if g, u, err := store.ReadEpochs(ctx, "u-other"); err != nil || g != 16 || u != 0 {
		t.Fatalf("isolated user ReadEpochs: g=%d u=%d err=%v", g, u, err)
	}
}

func TestCacheEpochStoreSentinelAlignmentAndService(t *testing.T) {
	if !errors.Is(ErrEmptyUserID, cacheepoch.ErrEmptyUserID) || ErrEmptyUserID != cacheepoch.ErrEmptyUserID {
		t.Fatalf("ErrEmptyUserID must align with cacheepoch.ErrEmptyUserID")
	}

	mem := &cacheEpochMemFake{docs: make(map[string]cacheEpochDoc)}
	store := newCacheEpochStore(mem)
	ctx := context.Background()

	if _, err := store.BumpUser(ctx, "   "); !errors.Is(err, cacheepoch.ErrEmptyUserID) || !errors.Is(err, ErrEmptyUserID) {
		t.Fatalf("BumpUser blank: want cacheepoch.ErrEmptyUserID & ErrEmptyUserID, got %v", err)
	}

	svc, err := cacheepoch.NewService(store, cacheepoch.WithTTL(0))
	if err != nil {
		t.Fatalf("cacheepoch.NewService: %v", err)
	}
	if _, err := svc.BumpGlobal(ctx); err != nil {
		t.Fatalf("svc.BumpGlobal: %v", err)
	}
	if _, err := svc.BumpUser(ctx, "u-42"); err != nil {
		t.Fatalf("svc.BumpUser: %v", err)
	}
	if _, err := svc.BumpUser(ctx, ""); !errors.Is(err, cacheepoch.ErrEmptyUserID) || !errors.Is(err, ErrEmptyUserID) {
		t.Fatalf("svc.BumpUser blank: want cacheepoch.ErrEmptyUserID & ErrEmptyUserID, got %v", err)
	}
	ep, err := svc.Epochs(ctx, "u-42")
	if err != nil || ep.Global != 1 || ep.User != 1 {
		t.Fatalf("svc.Epochs(u-42): got %+v err=%v", ep, err)
	}
}
