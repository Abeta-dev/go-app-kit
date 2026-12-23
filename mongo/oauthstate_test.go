package mongo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/oauthstate"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

func TestOAuthStateIndexSpecsAndEnsure(t *testing.T) {
	specs := oauthStateIndexSpecs()
	if len(specs) != 1 {
		t.Fatalf("expected 1 oauth state index, got %d", len(specs))
	}
	if specs[0].TTLSeconds == nil || *specs[0].TTLSeconds != 0 || len(specs[0].Keys) != 1 || specs[0].Keys[0].Key != "expires_at" {
		t.Fatalf("invalid TTL index spec: %+v", specs[0])
	}
	if err := EnsureOAuthStateIndexes(context.Background(), nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("EnsureOAuthStateIndexes(nil): %v", err)
	}

	var gotSpecs []indexSpec
	f := &fakeColl{
		onCreateIndexes: func(s []indexSpec) error {
			gotSpecs = s
			return nil
		},
	}
	store := newOAuthStateStore(f)
	if err := store.EnsureIndexes(context.Background()); err != nil {
		t.Fatalf("EnsureIndexes: %v", err)
	}
	if len(gotSpecs) != 1 || gotSpecs[0].Keys[0].Key != "expires_at" || gotSpecs[0].TTLSeconds == nil || *gotSpecs[0].TTLSeconds != 0 {
		t.Fatalf("unexpected created index specs: %+v", gotSpecs)
	}

	f.onCreateIndexes = func([]indexSpec) error { return errBoom }
	if err := store.EnsureIndexes(context.Background()); !errors.Is(err, errBoom) {
		t.Fatalf("EnsureIndexes err: %v", err)
	}
}

func TestOAuthStateStoreConstructorAndGuards(t *testing.T) {
	if _, err := NewOAuthStateStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("nil coll: %v", err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store, err := NewOAuthStateStore(&mdb.Collection{}, nil, WithOAuthStateClock(nil), WithOAuthStateClock(func() time.Time { return now }))
	if err != nil || store == nil || !store.now().Equal(now) {
		t.Fatalf("constructor: store=%v err=%v", store, err)
	}
	defaultStore, err := NewOAuthStateStore(&mdb.Collection{})
	if err != nil || defaultStore.now != nil {
		t.Fatalf("default store must use server clock (nil now): err=%v", err)
	}

	ctx := context.Background()
	canceled := canceledCtx()

	for _, s := range []*OAuthStateStore{nil, {}} {
		if err := s.EnsureIndexes(ctx); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("EnsureIndexes guard: %v", err)
		}
		if err := s.Save(ctx, "tok", []byte("p"), time.Minute); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("Save guard: %v", err)
		}
		if _, err := s.Consume(ctx, "tok"); !errors.Is(err, ErrNilCollection) {
			t.Fatalf("Consume guard: %v", err)
		}
	}

	s := newOAuthStateStore(&fakeColl{})
	if err := s.EnsureIndexes(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("EnsureIndexes canceled: %v", err)
	}
	if err := s.Save(canceled, "tok", []byte("p"), time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("Save canceled: %v", err)
	}
	if _, err := s.Consume(canceled, "tok"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Consume canceled: %v", err)
	}

	for _, blank := range []string{"", "   ", "\n\t"} {
		if err := s.Save(ctx, blank, []byte("p"), time.Minute); !errors.Is(err, ErrEmptyOAuthState) {
			t.Fatalf("Save blank %q: %v", blank, err)
		}
		if _, err := s.Consume(ctx, blank); !errors.Is(err, ErrEmptyOAuthState) {
			t.Fatalf("Consume blank %q: %v", blank, err)
		}
	}

	for _, badTTL := range []time.Duration{0, -time.Millisecond, -time.Minute} {
		if err := s.Save(ctx, "tok", []byte("p"), badTTL); !errors.Is(err, ErrInvalidOAuthStateTTL) {
			t.Fatalf("Save bad TTL %v: %v", badTTL, err)
		}
	}
}

func TestOAuthStateStoreServerTimeSaveAndConsume(t *testing.T) {
	ctx := context.Background()
	rawState := "server-clock-oauth-state-token"
	sum := sha256.Sum256([]byte(rawState))
	wantHash := hex.EncodeToString(sum[:])

	var (
		gotSaveFilter  bson.D
		gotSavePipe    bson.A
		gotSaveUpsert  bool
		gotConsumeFilt bson.D
	)
	f := &fakeColl{
		update: func(filter, update any, upsert bool) (int64, error) {
			gotSaveFilter = filter.(bson.D)
			gotSavePipe = update.(bson.A)
			gotSaveUpsert = upsert
			return 1, nil
		},
		fad: func(filter any, out any) (bool, error) {
			gotConsumeFilt = filter.(bson.D)
			*(out.(*oauthStateDoc)) = oauthStateDoc{ID: wantHash, Payload: []byte(`{"pkce":"srv"}`)}
			return true, nil
		},
	}
	s := newOAuthStateStore(f) // default server clock (s.now == nil)

	payload := []byte(`{"pkce":"srv"}`)
	if err := s.Save(ctx, rawState, payload, 500*time.Microsecond); err != nil {
		t.Fatalf("Save server-time: %v", err)
	}
	if !gotSaveUpsert || len(gotSaveFilter) != 2 || gotSaveFilter[0].Value != wantHash || gotSaveFilter[1].Value != insertOnlyStatus {
		t.Fatalf("unexpected server-time Save filter/upsert: %+v upsert=%v", gotSaveFilter, gotSaveUpsert)
	}
	setFields := gotSavePipe[0].(bson.D)[0].Value.(bson.D)
	if len(setFields) != 3 || setFields[0].Value != "$$NOW" || setFields[1].Key != "expires_at" || setFields[2].Key != "payload" {
		t.Fatalf("unexpected server-time Save pipeline: %+v", setFields)
	}

	// Empty payload omits the payload field in the server-time pipeline.
	if err := s.Save(ctx, rawState, nil, time.Minute); err != nil {
		t.Fatalf("Save empty payload: %v", err)
	}
	emptyFields := gotSavePipe[0].(bson.D)[0].Value.(bson.D)
	if len(emptyFields) != 2 {
		t.Fatalf("empty payload should omit payload field, got %+v", emptyFields)
	}

	// Consume uses BSON $type: "date" paired with $expr {$gt: ["$expires_at", "$$NOW"]}.
	gotPayload, err := s.Consume(ctx, rawState)
	if err != nil || string(gotPayload) != `{"pkce":"srv"}` {
		t.Fatalf("Consume server-time: payload=%q err=%v", gotPayload, err)
	}
	if len(gotConsumeFilt) != 3 || gotConsumeFilt[0].Value != wantHash ||
		gotConsumeFilt[1].Key != "expires_at" || gotConsumeFilt[1].Value.(bson.D)[0].Key != "$type" ||
		gotConsumeFilt[2].Key != "$expr" {
		t.Fatalf("unexpected server-time Consume filter: %+v", gotConsumeFilt)
	}

	// Duplicate key maps to ErrOAuthStateExists on server-time path too.
	f.update = func(_, _ any, _ bool) (int64, error) { return 0, dupKeyErr() }
	if err := s.Save(ctx, rawState, nil, time.Minute); !errors.Is(err, ErrOAuthStateExists) {
		t.Fatalf("duplicate server-time Save: %v", err)
	}
}

func TestOAuthStateStoreSaveAndConsume(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	rawState := "secret-raw-oauth-state-token-9f8e7d6c"
	sum := sha256.Sum256([]byte(rawState))
	wantHash := hex.EncodeToString(sum[:])

	var (
		savedDoc  oauthStateDoc
		gotFilter bson.D
	)
	f := &fakeColl{
		insert: func(doc any) error {
			savedDoc = doc.(oauthStateDoc)
			return nil
		},
		fad: func(filter any, out any) (bool, error) {
			gotFilter = filter.(bson.D)
			*(out.(*oauthStateDoc)) = savedDoc
			return true, nil
		},
	}
	s := newOAuthStateStore(f, WithOAuthStateClock(func() time.Time { return now }))

	// Save hashes state with SHA-256 hex, clones payload, and rounds sub-ms TTL up.
	payload := []byte(`{"verifier":"pkce-xyz","user":"u1"}`)
	if err := s.Save(ctx, " "+rawState+" ", payload, 500*time.Microsecond); err != nil {
		t.Fatalf("Save: %v", err)
	}
	payload[0] = 'X' // caller mutation must not affect stored payload
	if savedDoc.ID != wantHash {
		t.Fatalf("stored _id = %q, want SHA-256 hex %q", savedDoc.ID, wantHash)
	}
	if strings.Contains(savedDoc.ID, rawState) {
		t.Fatal("raw plaintext state must never be stored")
	}
	if string(savedDoc.Payload) != `{"verifier":"pkce-xyz","user":"u1"}` {
		t.Fatalf("payload was not defensively cloned: %q", savedDoc.Payload)
	}
	if !savedDoc.CreatedAt.Equal(now) || !savedDoc.ExpiresAt.Equal(now.Add(time.Millisecond)) {
		t.Fatalf("timestamps: created=%v expires=%v", savedDoc.CreatedAt, savedDoc.ExpiresAt)
	}

	// Consume issues atomic FindOneAndDelete with {_id: hash, expires_at: {$type: "date", $gt: now}}.
	gotPayload, err := s.Consume(ctx, " "+rawState+" ")
	if err != nil || !bytes.Equal(gotPayload, []byte(`{"verifier":"pkce-xyz","user":"u1"}`)) {
		t.Fatalf("Consume: payload=%q err=%v", gotPayload, err)
	}
	if len(gotFilter) != 2 || gotFilter[0].Key != "_id" || gotFilter[0].Value != wantHash || gotFilter[1].Key != "expires_at" {
		t.Fatalf("unexpected Consume filter: %+v", gotFilter)
	}
	expCond := gotFilter[1].Value.(bson.D)
	if len(expCond) != 2 || expCond[0].Key != "$type" || expCond[0].Value != "date" ||
		expCond[1].Key != "$gt" || !expCond[1].Value.(time.Time).Equal(now) {
		t.Fatalf("unexpected expires_at predicate: %+v", expCond)
	}
	// Mutating returned payload does not mutate stored copy.
	gotPayload[0] = 'Z'
	if savedDoc.Payload[0] != '{' {
		t.Fatal("Consume must return a defensive copy of payload")
	}

	// Missing / expired / already-consumed state returns ErrOAuthStateNotFound.
	f.fad = func(any, any) (bool, error) { return false, nil }
	if _, err := s.Consume(ctx, rawState); !errors.Is(err, ErrOAuthStateNotFound) {
		t.Fatalf("Consume miss: %v", err)
	}

	// Duplicate state on Save fails closed with ErrOAuthStateExists without leaking raw state.
	f.insert = func(any) error { return dupKeyErr() }
	err = s.Save(ctx, rawState, nil, time.Minute)
	if !errors.Is(err, ErrOAuthStateExists) || strings.Contains(err.Error(), rawState) {
		t.Fatalf("duplicate Save: %v", err)
	}

	// Other DB errors propagate cleanly.
	f.insert = func(any) error { return errBoom }
	if err := s.Save(ctx, rawState, nil, time.Minute); !errors.Is(err, errBoom) {
		t.Fatalf("Save err: %v", err)
	}
	f.fad = func(any, any) (bool, error) { return false, errBoom }
	if _, err := s.Consume(ctx, rawState); !errors.Is(err, errBoom) {
		t.Fatalf("Consume err: %v", err)
	}
}

type oauthStateMemFake struct {
	mu   sync.Mutex
	docs map[string]oauthStateDoc
}

func (m *oauthStateMemFake) updateOne(context.Context, any, any, bool) (int64, error) { return 0, nil }
func (m *oauthStateMemFake) findOne(context.Context, any, bson.D, any) (bool, error) {
	return false, nil
}
func (m *oauthStateMemFake) findOneAndUpdate(context.Context, any, any, bson.D, any) (bool, error) {
	return false, nil
}
func (m *oauthStateMemFake) findOneAndUpsert(context.Context, any, any, any) (bool, error) {
	return false, nil
}
func (m *oauthStateMemFake) deleteOne(context.Context, any) (int64, error)       { return 0, nil }
func (m *oauthStateMemFake) deleteMany(context.Context, any) (int64, error)      { return 0, nil }
func (m *oauthStateMemFake) find(context.Context, any, bson.D, int64, any) error { return nil }
func (m *oauthStateMemFake) createIndexes(context.Context, []indexSpec) error    { return nil }

func (m *oauthStateMemFake) insertOne(_ context.Context, doc any) error {
	d := doc.(oauthStateDoc)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.docs[d.ID]; exists {
		return dupKeyErr()
	}
	m.docs[d.ID] = d
	return nil
}

func (m *oauthStateMemFake) findOneAndDelete(_ context.Context, filter any, out any) (bool, error) {
	f := filter.(bson.D)
	id := f[0].Value.(string)
	expCond := f[1].Value.(bson.D)
	now := expCond[1].Value.(time.Time)

	m.mu.Lock()
	defer m.mu.Unlock()
	doc, ok := m.docs[id]
	if !ok || !doc.ExpiresAt.After(now) {
		return false, nil
	}
	delete(m.docs, id)
	*(out.(*oauthStateDoc)) = doc
	return true, nil
}

func TestOAuthStateStoreConcurrencyAndExpiryOffline(t *testing.T) {
	var mu sync.Mutex
	cur := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	mem := &oauthStateMemFake{docs: make(map[string]oauthStateDoc)}
	store := newOAuthStateStore(mem, WithOAuthStateClock(clock))
	ctx := context.Background()

	// Duplicate Save fails closed.
	if err := store.Save(ctx, "state-race", []byte("verifier-1"), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, "state-race", []byte("verifier-2"), 5*time.Minute); !errors.Is(err, ErrOAuthStateExists) {
		t.Fatalf("duplicate Save must fail closed: %v", err)
	}

	// Single-use atomicity under concurrent Consume attempts.
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := store.Consume(ctx, "state-race")
			if err == nil {
				if string(got) != "verifier-1" {
					t.Errorf("unexpected payload %q", got)
				}
				wins.Add(1)
			} else if !errors.Is(err, ErrOAuthStateNotFound) {
				t.Errorf("unexpected consume error: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("exactly 1 concurrent consumer must win, got %d", wins.Load())
	}

	// Expired state cannot be consumed.
	if err := store.Save(ctx, "state-exp", []byte("v"), time.Minute); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	cur = cur.Add(time.Minute)
	mu.Unlock()
	if _, err := store.Consume(ctx, "state-exp"); !errors.Is(err, ErrOAuthStateNotFound) {
		t.Fatalf("expired state must return ErrOAuthStateNotFound, got %v", err)
	}
}

func TestOAuthStateStoreSentinelAlignmentAndSealedStore(t *testing.T) {
	if !errors.Is(ErrOAuthStateNotFound, oauthstate.ErrStateNotFound) || ErrOAuthStateNotFound != oauthstate.ErrStateNotFound {
		t.Fatalf("ErrOAuthStateNotFound must align with oauthstate.ErrStateNotFound")
	}
	if !errors.Is(ErrEmptyOAuthState, oauthstate.ErrEmptyState) || ErrEmptyOAuthState != oauthstate.ErrEmptyState {
		t.Fatalf("ErrEmptyOAuthState must align with oauthstate.ErrEmptyState")
	}
	if !errors.Is(ErrInvalidOAuthStateTTL, oauthstate.ErrInvalidTTL) || ErrInvalidOAuthStateTTL != oauthstate.ErrInvalidTTL {
		t.Fatalf("ErrInvalidOAuthStateTTL must align with oauthstate.ErrInvalidTTL")
	}

	var mu sync.Mutex
	cur := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	mem := &oauthStateMemFake{docs: make(map[string]oauthStateDoc)}
	store := newOAuthStateStore(mem, WithOAuthStateClock(clock))

	key := bytes.Repeat([]byte{0x42}, 32)
	sealer, err := oauthstate.NewSealer(key, oauthstate.WithNowFunc(clock))
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	sealed, err := oauthstate.NewSealedStore(sealer, store)
	if err != nil {
		t.Fatalf("NewSealedStore: %v", err)
	}

	ctx := context.Background()
	type statePayload struct {
		Verifier string `json:"verifier"`
		UserID   string `json:"user_id"`
	}
	aad := []byte("provider:google:tenant-1")

	// Missing state returns an error matching both oauthstate.ErrStateNotFound and mongo.ErrOAuthStateNotFound.
	var missingOut statePayload
	if err := sealed.Consume(ctx, "never-issued-token", aad, &missingOut); !errors.Is(err, oauthstate.ErrStateNotFound) || !errors.Is(err, ErrOAuthStateNotFound) {
		t.Fatalf("missing SealedStore.Consume: want oauthstate.ErrStateNotFound & ErrOAuthStateNotFound, got %v", err)
	}

	// Issue -> Consume round-trip succeeds, and replay fails closed with oauthstate.ErrStateNotFound.
	rawState, err := sealed.Issue(ctx, statePayload{Verifier: "pkce-123", UserID: "u-1"}, aad, 5*time.Minute)
	if err != nil {
		t.Fatalf("SealedStore.Issue: %v", err)
	}
	var got statePayload
	if err := sealed.Consume(ctx, rawState, aad, &got); err != nil {
		t.Fatalf("SealedStore.Consume: %v", err)
	}
	if got.Verifier != "pkce-123" || got.UserID != "u-1" {
		t.Fatalf("unexpected opened payload: %+v", got)
	}
	var replayOut statePayload
	if err := sealed.Consume(ctx, rawState, aad, &replayOut); !errors.Is(err, oauthstate.ErrStateNotFound) || !errors.Is(err, ErrOAuthStateNotFound) {
		t.Fatalf("replayed SealedStore.Consume: want oauthstate.ErrStateNotFound & ErrOAuthStateNotFound, got %v", err)
	}

	// Expired state via SealedStore fails closed with oauthstate.ErrStateNotFound.
	expState, err := sealed.Issue(ctx, statePayload{Verifier: "pkce-exp", UserID: "u-2"}, aad, time.Minute)
	if err != nil {
		t.Fatalf("SealedStore.Issue(exp): %v", err)
	}
	mu.Lock()
	cur = cur.Add(time.Minute)
	mu.Unlock()
	var expOut statePayload
	if err := sealed.Consume(ctx, expState, aad, &expOut); !errors.Is(err, oauthstate.ErrStateNotFound) || !errors.Is(err, ErrOAuthStateNotFound) {
		t.Fatalf("expired SealedStore.Consume: want oauthstate.ErrStateNotFound & ErrOAuthStateNotFound, got %v", err)
	}
}
