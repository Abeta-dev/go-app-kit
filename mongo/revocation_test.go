package mongo

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/revocation"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

func TestRevocationIndexSpecs(t *testing.T) {
	specs := revocationIndexSpecs()
	if len(specs) != 2 {
		t.Fatalf("expected 2 revocation indexes, got %d", len(specs))
	}
	if !specs[0].Unique || len(specs[0].Keys) != 2 || specs[0].Keys[0].Key != "kind" || specs[0].Keys[1].Key != "id" {
		t.Fatalf("unique (kind, id) index invalid: %+v", specs[0])
	}
	if specs[1].TTLSeconds == nil || *specs[1].TTLSeconds != 0 || len(specs[1].Keys) != 1 || specs[1].Keys[0].Key != "expires_at" {
		t.Fatalf("TTL index on expires_at invalid: %+v", specs[1])
	}
	if err := EnsureRevocationIndexes(context.Background(), nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("nil coll indexes: %v", err)
	}
}

func TestRevocationStoreConstructor(t *testing.T) {
	if _, err := NewRevocationStore(nil); !errors.Is(err, ErrNilCollection) {
		t.Fatalf("nil coll: %v", err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store, err := NewRevocationStore(&mdb.Collection{}, nil, WithRevocationClock(nil), WithRevocationClock(func() time.Time { return now }))
	if err != nil || store == nil || store.now == nil {
		t.Fatalf("constructor: store=%v err=%v", store, err)
	}
}

func TestRevocationValidationAndContext(t *testing.T) {
	s := newRevocationStore(&fakeColl{})
	ctx := context.Background()
	future := time.Now().Add(time.Hour)

	if revoked, err := s.IsRevoked(canceledCtx(), revocation.KindToken, "jti-1"); !errors.Is(err, context.Canceled) || !revoked {
		t.Fatalf("IsRevoked canceled must fail closed (true, err): revoked=%v err=%v", revoked, err)
	}
	if err := s.Revoke(canceledCtx(), revocation.KindToken, "jti-1", future); !errors.Is(err, context.Canceled) {
		t.Fatalf("Revoke canceled: %v", err)
	}
	if _, revoked, err := s.SubjectRevokedAt(canceledCtx(), "sub-1"); !errors.Is(err, context.Canceled) || !revoked {
		t.Fatalf("SubjectRevokedAt canceled must fail closed (zero, true, err): revoked=%v err=%v", revoked, err)
	}
	if err := s.RevokeSubjectAt(canceledCtx(), "sub-1", time.Now(), future); !errors.Is(err, context.Canceled) {
		t.Fatalf("RevokeSubjectAt canceled: %v", err)
	}

	if revoked, err := s.IsRevoked(ctx, revocation.Kind("session"), "k"); !errors.Is(err, revocation.ErrInvalidKind) || !revoked {
		t.Fatalf("IsRevoked invalid kind must fail closed: revoked=%v err=%v", revoked, err)
	}
	if err := s.Revoke(ctx, revocation.Kind(""), "k", future); !errors.Is(err, revocation.ErrInvalidKind) {
		t.Fatalf("Revoke invalid kind: %v", err)
	}

	if revoked, err := s.IsRevoked(ctx, revocation.KindToken, "   "); !errors.Is(err, revocation.ErrEmptyKey) || !revoked {
		t.Fatalf("IsRevoked blank key must fail closed: revoked=%v err=%v", revoked, err)
	}
	if err := s.Revoke(ctx, revocation.KindToken, "", future); !errors.Is(err, revocation.ErrEmptyKey) {
		t.Fatalf("Revoke blank key: %v", err)
	}
	if _, revoked, err := s.SubjectRevokedAt(ctx, " "); !errors.Is(err, revocation.ErrEmptyKey) || !revoked {
		t.Fatalf("SubjectRevokedAt blank key must fail closed: revoked=%v err=%v", revoked, err)
	}
	if err := s.RevokeSubjectAt(ctx, " ", time.Now(), future); !errors.Is(err, revocation.ErrEmptyKey) {
		t.Fatalf("RevokeSubjectAt blank key: %v", err)
	}
}

func TestRevocationStoreReads(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	revokedExact := time.Date(2026, 6, 1, 11, 30, 0, 123456789, time.UTC)
	ctx := context.Background()

	// Custom clock mode checks explicit $gt now in activeFilter.
	var lastFilter bson.D
	f := &fakeColl{
		onFindOne: func(filter any, _ bson.D, out any) (bool, error) {
			lastFilter = filter.(bson.D)
			return false, nil
		},
	}
	s := newRevocationStore(f, WithRevocationClock(func() time.Time { return now }))

	revoked, err := s.IsRevoked(ctx, revocation.KindToken, " jti-1 ")
	if err != nil || revoked {
		t.Fatalf("expected not revoked: revoked=%v err=%v", revoked, err)
	}
	if len(lastFilter) != 3 || lastFilter[0].Value != "token" || lastFilter[1].Value != "jti-1" || lastFilter[2].Key != "$or" {
		t.Fatalf("unexpected custom-clock filter: %+v", lastFilter)
	}

	// Server-time mode uses $expr / $$NOW in activeFilter.
	sServer := newRevocationStore(f)
	f.onFindOne = func(filter any, _ bson.D, out any) (bool, error) {
		lastFilter = filter.(bson.D)
		*(out.(*revocationDoc)) = revocationDoc{
			Kind:        string(revocation.KindSubject),
			ID:          "user-1",
			RevokedAt:   revokedExact.Truncate(time.Millisecond),
			RevokedAtNs: revokedExact.UnixNano(),
		}
		return true, nil
	}
	if ok, err := sServer.IsRevoked(ctx, revocation.KindSubject, "user-1"); err != nil || !ok {
		t.Fatalf("server-time IsRevoked: ok=%v err=%v", ok, err)
	}
	orClauses := lastFilter[2].Value.(bson.A)
	expClause := orClauses[1].(bson.D)
	if len(expClause) != 2 || expClause[1].Key != "$expr" {
		t.Fatalf("server-time activeFilter must use $expr $$NOW: %+v", expClause)
	}

	// SubjectRevokedAt returns exact nanosecond timestamp when RevokedAtNs is present.
	gotAt, ok, err := sServer.SubjectRevokedAt(ctx, " user-1 ")
	if err != nil || !ok || !gotAt.Equal(revokedExact) {
		t.Fatalf("SubjectRevokedAt exact ns: at=%v ok=%v err=%v", gotAt, ok, err)
	}

	// SubjectRevokedAt falls back to RevokedAt when RevokedAtNs is 0.
	fallbackAt := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	f.onFindOne = func(_ any, _ bson.D, out any) (bool, error) {
		*(out.(*revocationDoc)) = revocationDoc{Kind: "subject", ID: "user-2", RevokedAt: fallbackAt}
		return true, nil
	}
	gotAt, ok, err = sServer.SubjectRevokedAt(ctx, "user-2")
	if err != nil || !ok || !gotAt.Equal(fallbackAt) {
		t.Fatalf("SubjectRevokedAt fallback: at=%v ok=%v err=%v", gotAt, ok, err)
	}

	// SubjectRevokedAt miss returns (zero, false, nil).
	f.onFindOne = func(any, bson.D, any) (bool, error) { return false, nil }
	if gotAt, ok, err := sServer.SubjectRevokedAt(ctx, "user-missing"); err != nil || ok || !gotAt.IsZero() {
		t.Fatalf("SubjectRevokedAt miss: at=%v ok=%v err=%v", gotAt, ok, err)
	}

	// Read errors fail closed (true, err).
	f.onFindOne = func(any, bson.D, any) (bool, error) { return false, errBoom }
	if revoked, err := s.IsRevoked(ctx, revocation.KindToken, "jti-1"); !errors.Is(err, errBoom) || !revoked {
		t.Fatalf("IsRevoked err must fail closed: revoked=%v err=%v", revoked, err)
	}
	if _, revoked, err := s.SubjectRevokedAt(ctx, "user-1"); !errors.Is(err, errBoom) || !revoked {
		t.Fatalf("SubjectRevokedAt err must fail closed: revoked=%v err=%v", revoked, err)
	}
}

func TestRevocationStoreWrites(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	var (
		gotFilter bson.D
		gotUpdate any
		gotUpsert bool
		delFilter bson.D
		calls     int
	)
	f := &fakeColl{
		update: func(filter, update any, upsert bool) (int64, error) {
			calls++
			gotFilter = filter.(bson.D)
			gotUpdate = update
			gotUpsert = upsert
			return 1, nil
		},
		del: func(filter any) (int64, error) {
			delFilter = filter.(bson.D)
			return 1, nil
		},
	}

	s := newRevocationStore(f, WithRevocationClock(func() time.Time { return now }))

	// 1. Finite future expiry with sub-millisecond remainder rounds up cleanly.
	subMsExp := now.Add(500 * time.Microsecond)
	if err := s.Revoke(ctx, revocation.KindToken, " jti-subms ", subMsExp); err != nil {
		t.Fatalf("Revoke sub-ms: %v", err)
	}
	if !gotUpsert || gotFilter[0].Value != "token" || gotFilter[1].Value != "jti-subms" {
		t.Fatalf("unexpected filter/upsert: %+v upsert=%v", gotFilter, gotUpsert)
	}
	if got := ceilTimeMillis(subMsExp); !got.Equal(now.Add(time.Millisecond)) {
		t.Fatalf("ceilTimeMillis sub-ms: got=%v want=%v", got, now.Add(time.Millisecond))
	}
	if got := ceilTimeMillis(now.Add(time.Second)); !got.Equal(now.Add(time.Second)) {
		t.Fatalf("ceilTimeMillis whole-ms: got=%v", got)
	}

	// 2. Permanent revocation (zero expiresAt) sets expires_at to $$REMOVE.
	if err := s.Revoke(ctx, revocation.KindToken, "jti-perm", time.Time{}); err != nil {
		t.Fatalf("Revoke permanent: %v", err)
	}
	pipeline := gotUpdate.(bson.A)
	setDoc := pipeline[0].(bson.D)[0].Value.(bson.D)
	var expVal any
	for _, elem := range setDoc {
		if elem.Key == "expires_at" {
			expVal = elem.Value
		}
	}
	if expVal != "$$REMOVE" {
		t.Fatalf("permanent revocation must set expires_at to $$REMOVE, got %#v", expVal)
	}

	// 3. Already-expired revocation calls deleteOne with $lte filter (custom clock).
	if err := s.Revoke(ctx, revocation.KindToken, "jti-expired", now.Add(-time.Second)); err != nil {
		t.Fatalf("Revoke already-expired: %v", err)
	}
	if len(delFilter) != 3 || delFilter[1].Value != "jti-expired" || delFilter[2].Key != "expires_at" {
		t.Fatalf("expected expired delete filter, got %+v", delFilter)
	}

	// 4. Server-time already-expired revocation uses $expr $$NOW delete filter, and default clock RevokeSubjectAt with zero revokedAt.
	sServer := newRevocationStore(f)
	if err := sServer.Revoke(ctx, revocation.KindToken, "jti-expired-srv", time.Now().Add(-time.Hour)); err != nil {
		t.Fatalf("server Revoke expired: %v", err)
	}
	if len(delFilter) != 4 || delFilter[3].Key != "$expr" {
		t.Fatalf("server expired delete must use $expr $$NOW, got %+v", delFilter)
	}
	if err := sServer.RevokeSubjectAt(ctx, "user-1", time.Time{}, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("server RevokeSubjectAt zero revokedAt: %v", err)
	}

	// 5. SERVER-14322 E11000 retry succeeds across concurrent collisions and respects context cancellation.
	calls = 0
	f.update = func(_, _ any, _ bool) (int64, error) {
		calls++
		if calls < 3 {
			return 0, dupKeyErr()
		}
		return 1, nil
	}
	if err := s.RevokeSubjectAt(ctx, "user-race", now, now.Add(time.Hour)); err != nil || calls != 3 {
		t.Fatalf("SERVER-14322 retry: err=%v calls=%d", err, calls)
	}

	// Context canceled between E11000 retries stops immediately without extra DB writes.
	retryCtx, cancelRetry := context.WithCancel(ctx)
	cancelCalls := 0
	f.update = func(_, _ any, _ bool) (int64, error) {
		cancelCalls++
		cancelRetry()
		return 0, dupKeyErr()
	}
	if err := s.Revoke(retryCtx, revocation.KindToken, "jti-cancel-race", now.Add(time.Hour)); !errors.Is(err, context.Canceled) || cancelCalls != 1 {
		t.Fatalf("expected context.Canceled after 1 attempt, got err=%v calls=%d", err, cancelCalls)
	}

	// Exhausted E11000 retries returns wrapped duplicate-key error after maxRevocationUpsertAttempts.
	exhaustCalls := 0
	f.update = func(_, _ any, _ bool) (int64, error) {
		exhaustCalls++
		return 0, dupKeyErr()
	}
	if err := s.Revoke(ctx, revocation.KindToken, "jti-exhaust-race", now.Add(time.Hour)); !IsDuplicateKey(err) || exhaustCalls != maxRevocationUpsertAttempts {
		t.Fatalf("expected exhausted dupKey after %d attempts, got err=%v calls=%d", maxRevocationUpsertAttempts, err, exhaustCalls)
	}

	// 6. Write and delete errors propagate.
	f.update = func(_, _ any, _ bool) (int64, error) { return 0, errBoom }
	if err := s.Revoke(ctx, revocation.KindToken, "jti-err", now.Add(time.Hour)); !errors.Is(err, errBoom) {
		t.Fatalf("upsert error: %v", err)
	}
	f.del = func(any) (int64, error) { return 0, errBoom }
	if err := s.Revoke(ctx, revocation.KindToken, "jti-del-err", now.Add(-time.Second)); !errors.Is(err, errBoom) {
		t.Fatalf("delete error: %v", err)
	}
}

// revocationMemoryFake simulates MongoDB revocation storage for end-to-end Checker wiring tests.
type revocationMemoryFake struct {
	mu   sync.Mutex
	now  func() time.Time
	docs map[string]revocationDoc
}

func (r *revocationMemoryFake) insertOne(context.Context, any) error { return nil }
func (r *revocationMemoryFake) findOneAndUpdate(context.Context, any, any, bson.D, any) (bool, error) {
	return false, nil
}
func (r *revocationMemoryFake) findOneAndUpsert(context.Context, any, any, any) (bool, error) {
	return false, nil
}
func (r *revocationMemoryFake) findOneAndDelete(context.Context, any, any) (bool, error) {
	return false, nil
}
func (r *revocationMemoryFake) deleteMany(context.Context, any) (int64, error)      { return 0, nil }
func (r *revocationMemoryFake) find(context.Context, any, bson.D, int64, any) error { return nil }
func (r *revocationMemoryFake) createIndexes(context.Context, []indexSpec) error    { return nil }

func (r *revocationMemoryFake) findOne(_ context.Context, filter any, _ bson.D, out any) (bool, error) {
	f := filter.(bson.D)
	key := f[0].Value.(string) + ":" + f[1].Value.(string)
	r.mu.Lock()
	defer r.mu.Unlock()
	doc, ok := r.docs[key]
	if !ok {
		return false, nil
	}
	if doc.ExpiresAt != nil && !r.now().UTC().Before(*doc.ExpiresAt) {
		return false, nil
	}
	*(out.(*revocationDoc)) = doc
	return true, nil
}

func (r *revocationMemoryFake) updateOne(_ context.Context, filter, update any, _ bool) (int64, error) {
	f := filter.(bson.D)
	kind := f[0].Value.(string)
	id := f[1].Value.(string)
	key := kind + ":" + id

	stage := update.(bson.A)[0].(bson.D)[0].Value.(bson.D)
	var newRevoked time.Time
	var newRevokedNs int64
	var newExpires *time.Time
	for _, elem := range stage {
		switch elem.Key {
		case "revoked_at":
			newRevoked = elem.Value.(bson.D)[0].Value.(bson.D)[2].Value.(time.Time)
		case "revoked_at_ns":
			newRevokedNs = elem.Value.(bson.D)[0].Value.(bson.D)[2].Value.(int64)
		case "expires_at":
			if cond, ok := elem.Value.(bson.D); ok {
				t := cond[0].Value.(bson.D)[2].Value.(time.Time)
				newExpires = &t
			}
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC()
	cur, exists := r.docs[key]
	active := exists && (cur.ExpiresAt == nil || now.Before(*cur.ExpiresAt))
	if active {
		if cur.RevokedAt.After(newRevoked) {
			newRevoked = cur.RevokedAt
		}
		if cur.RevokedAtNs > newRevokedNs {
			newRevokedNs = cur.RevokedAtNs
		}
		if cur.ExpiresAt == nil || newExpires == nil {
			newExpires = nil
		} else if cur.ExpiresAt.After(*newExpires) {
			cp := *cur.ExpiresAt
			newExpires = &cp
		}
	}
	r.docs[key] = revocationDoc{
		Kind:        kind,
		ID:          id,
		RevokedAt:   newRevoked,
		RevokedAtNs: newRevokedNs,
		ExpiresAt:   newExpires,
		UpdatedAt:   now,
	}
	return 1, nil
}

func (r *revocationMemoryFake) deleteOne(_ context.Context, filter any) (int64, error) {
	f := filter.(bson.D)
	key := f[0].Value.(string) + ":" + f[1].Value.(string)
	r.mu.Lock()
	defer r.mu.Unlock()
	doc, ok := r.docs[key]
	if !ok || doc.ExpiresAt == nil || r.now().UTC().Before(*doc.ExpiresAt) {
		return 0, nil
	}
	delete(r.docs, key)
	return 1, nil
}

func TestRevocationStoreWithCheckerEndToEndOffline(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	mem := &revocationMemoryFake{now: clock, docs: make(map[string]revocationDoc)}
	store := newRevocationStore(mem, WithRevocationClock(clock))

	checker, err := revocation.NewChecker(store,
		revocation.WithClock(clock),
		revocation.WithPositiveTTL(time.Minute),
		revocation.WithNegativeTTL(0),
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Token revocation round-trip.
	if revoked, err := checker.IsTokenRevoked(ctx, "jti-42"); err != nil || revoked {
		t.Fatalf("fresh token must not be revoked: %v %v", revoked, err)
	}
	if err := checker.RevokeToken(ctx, "jti-42", now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if revoked, err := checker.IsTokenRevoked(ctx, "jti-42"); err != nil || !revoked {
		t.Fatalf("revoked token must be rejected: %v %v", revoked, err)
	}

	// Subject cutoff distinguishes pre-revocation vs post-revocation tokens.
	if err := checker.RevokeSubject(ctx, "user-99", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if revoked, err := checker.IsSubjectRevokedBefore(ctx, "user-99", now.Add(-time.Second)); err != nil || !revoked {
		t.Fatalf("token issued before revocation must be rejected: %v %v", revoked, err)
	}
	if revoked, err := checker.IsSubjectRevokedBefore(ctx, "user-99", now.Add(time.Second)); err != nil || revoked {
		t.Fatalf("token issued after revocation must be allowed: %v %v", revoked, err)
	}
}
