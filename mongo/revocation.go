package mongo

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/abeta-dev/go-libs/revocation"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

const (
	// DefaultRevocationCollection is the conventional collection name for token and subject revocations.
	DefaultRevocationCollection = "revocations"

	maxRevocationUpsertAttempts = 3
)

// RevocationStore is a MongoDB-backed revocation.Backend and revocation.SubjectRevocationStore.
// Each revoked token or subject maps to one document keyed uniquely by (kind, id).
// A TTL index on expires_at (expireAfterSeconds: 0) garbage-collects expiring entries;
// permanent revocations omit expires_at so MongoDB never expires them. Active revocations
// advance monotonically on concurrent writes (never downgrading revoked_at or shortening
// expires_at), and reads exclude expired documents immediately even before MongoDB's
// background TTL monitor sweeps them.
type RevocationStore struct {
	c   collection
	now func() time.Time
}

var (
	_ revocation.Backend                = (*RevocationStore)(nil)
	_ revocation.SubjectRevocationStore = (*RevocationStore)(nil)
)

// RevocationOption configures a RevocationStore.
type RevocationOption func(*RevocationStore)

// WithRevocationClock overrides the clock used for expiry checks and default timestamps
// (deterministic tests). When unset, MongoDB server time ($$NOW) is used for read/write
// expiration comparisons.
func WithRevocationClock(now func() time.Time) RevocationOption {
	return func(s *RevocationStore) {
		if now != nil {
			s.now = now
		}
	}
}

// NewRevocationStore builds a RevocationStore over coll.
func NewRevocationStore(coll *mdb.Collection, opts ...RevocationOption) (*RevocationStore, error) {
	c, err := newDriverCollection(coll)
	if err != nil {
		return nil, err
	}
	return newRevocationStore(c, opts...), nil
}

func newRevocationStore(c collection, opts ...RevocationOption) *RevocationStore {
	s := &RevocationStore{c: c}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func revocationIndexSpecs() []indexSpec {
	zero := int32(0)
	return []indexSpec{
		{Keys: bson.D{{Key: "kind", Value: 1}, {Key: "id", Value: 1}}, Unique: true},
		{Keys: bson.D{{Key: "expires_at", Value: 1}}, TTLSeconds: &zero},
	}
}

// EnsureRevocationIndexes creates the unique (kind, id) lookup index and the
// expireAfterSeconds: 0 TTL index on expires_at idempotently.
func EnsureRevocationIndexes(ctx context.Context, coll *mdb.Collection) error {
	return ensureIndexes(ctx, coll, revocationIndexSpecs())
}

type revocationDoc struct {
	Kind        string     `bson:"kind"`
	ID          string     `bson:"id"`
	RevokedAt   time.Time  `bson:"revoked_at"`
	RevokedAtNs int64      `bson:"revoked_at_ns,omitempty"`
	ExpiresAt   *time.Time `bson:"expires_at,omitempty"`
	UpdatedAt   time.Time  `bson:"updated_at"`
}

func validateRevocation(ctx context.Context, kind revocation.Kind, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if kind != revocation.KindToken && kind != revocation.KindSubject {
		return "", revocation.ErrInvalidKind
	}
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return "", revocation.ErrEmptyKey
	}
	return trimmed, nil
}

func (s *RevocationStore) currentTime() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func ceilTimeMillis(t time.Time) time.Time {
	u := t.UTC()
	trunc := u.Truncate(time.Millisecond)
	if trunc.Before(u) {
		return trunc.Add(time.Millisecond)
	}
	return trunc
}

func (s *RevocationStore) activeFilter(kind revocation.Kind, key string) bson.D {
	var expiryClause bson.D
	if s.now != nil {
		expiryClause = bson.D{{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: s.now().UTC()}}}}
	} else {
		expiryClause = bson.D{
			{Key: "expires_at", Value: bson.D{{Key: "$type", Value: "date"}}},
			serverExprCmp("$gt", "expires_at"),
		}
	}
	return bson.D{
		{Key: "kind", Value: string(kind)},
		{Key: "id", Value: key},
		{Key: "$or", Value: bson.A{
			bson.D{{Key: "expires_at", Value: nil}},
			expiryClause,
		}},
	}
}

// IsRevoked reports whether (kind, key) has an active, unexpired revocation record.
// On validation, cancellation, or database errors it fails closed by returning (true, err).
func (s *RevocationStore) IsRevoked(ctx context.Context, kind revocation.Kind, key string) (bool, error) {
	k, err := validateRevocation(ctx, kind, key)
	if err != nil {
		return true, err
	}
	var doc revocationDoc
	found, err := s.c.findOne(ctx, s.activeFilter(kind, k), nil, &doc)
	if err != nil {
		return true, fmt.Errorf("mongo: failed to check revocation: %w", err)
	}
	return found, nil
}

// SubjectRevokedAt returns the active revocation cutoff timestamp for subjectID, if any.
// On validation, cancellation, or database errors it fails closed by returning (zero, true, err).
func (s *RevocationStore) SubjectRevokedAt(ctx context.Context, subjectID string) (time.Time, bool, error) {
	k, err := validateRevocation(ctx, revocation.KindSubject, subjectID)
	if err != nil {
		return time.Time{}, true, err
	}
	var doc revocationDoc
	found, err := s.c.findOne(ctx, s.activeFilter(revocation.KindSubject, k), nil, &doc)
	if err != nil {
		return time.Time{}, true, fmt.Errorf("mongo: failed to query subject revocation: %w", err)
	}
	if !found {
		return time.Time{}, false, nil
	}
	revokedAt := doc.RevokedAt.UTC()
	if doc.RevokedAtNs != 0 {
		if nsAt := time.Unix(0, doc.RevokedAtNs).UTC(); nsAt.After(revokedAt) {
			revokedAt = nsAt
		}
	}
	return revokedAt, true, nil
}

// Revoke records a revocation for (kind, key) until expiresAt (zero means permanent).
// Active revocations are never shortened or deleted by an earlier or already-expired
// expiresAt. Already-expired writes remove any stale expired document without touching
// active revocations.
func (s *RevocationStore) Revoke(ctx context.Context, kind revocation.Kind, key string, expiresAt time.Time) error {
	k, err := validateRevocation(ctx, kind, key)
	if err != nil {
		return err
	}
	now := s.currentTime()
	return s.upsertRevocation(ctx, kind, k, now, expiresAt, now)
}

// RevokeSubjectAt records a subject revocation effective at revokedAt until expiresAt
// (zero expiresAt means permanent; zero revokedAt defaults to the current time). Active
// subject revocation cutoffs and expirations advance monotonically and never downgrade
// backwards or delete an active longer revocation.
func (s *RevocationStore) RevokeSubjectAt(ctx context.Context, subjectID string, revokedAt, expiresAt time.Time) error {
	k, err := validateRevocation(ctx, revocation.KindSubject, subjectID)
	if err != nil {
		return err
	}
	now := s.currentTime()
	if revokedAt.IsZero() {
		revokedAt = now
	}
	return s.upsertRevocation(ctx, revocation.KindSubject, k, revokedAt.UTC(), expiresAt, now)
}

func (s *RevocationStore) deleteIfExpired(ctx context.Context, kind revocation.Kind, key string, now time.Time) error {
	var filter bson.D
	if s.now != nil {
		filter = bson.D{
			{Key: "kind", Value: string(kind)},
			{Key: "id", Value: key},
			{Key: "expires_at", Value: bson.D{{Key: "$lte", Value: now}}},
		}
	} else {
		filter = bson.D{
			{Key: "kind", Value: string(kind)},
			{Key: "id", Value: key},
			{Key: "expires_at", Value: bson.D{{Key: "$type", Value: "date"}}},
			serverExprCmp("$lte", "expires_at"),
		}
	}
	if _, err := s.c.deleteOne(ctx, filter); err != nil {
		return fmt.Errorf("mongo: failed to prune expired revocation: %w", err)
	}
	return nil
}

func (s *RevocationStore) buildRevocationPipeline(kind revocation.Kind, key string, revokedAt, expiresAt, now time.Time) bson.A {
	var nowExpr any = "$$NOW"
	if s.now != nil {
		nowExpr = now
	}
	revokedAtUTC := revokedAt.UTC()
	revokedAtNs := revokedAtUTC.UnixNano()

	hasDoc := bson.D{{Key: "$ne", Value: bson.A{bson.D{{Key: "$type", Value: "$revoked_at"}}, "missing"}}}
	isPermanent := bson.D{{Key: "$in", Value: bson.A{bson.D{{Key: "$type", Value: "$expires_at"}}, bson.A{"missing", "null"}}}}
	isFutureDate := bson.D{{Key: "$and", Value: bson.A{
		bson.D{{Key: "$eq", Value: bson.A{bson.D{{Key: "$type", Value: "$expires_at"}}, "date"}}},
		bson.D{{Key: "$gt", Value: bson.A{"$expires_at", nowExpr}}},
	}}}
	isActive := bson.D{{Key: "$and", Value: bson.A{
		hasDoc,
		bson.D{{Key: "$or", Value: bson.A{
			isPermanent,
			isFutureDate,
		}}},
	}}}

	var expiresExpr any
	if expiresAt.IsZero() {
		expiresExpr = "$$REMOVE"
	} else {
		exp := ceilTimeMillis(expiresAt)
		expiresExpr = bson.D{{Key: "$cond", Value: bson.D{
			{Key: "if", Value: isActive},
			{Key: "then", Value: bson.D{{Key: "$cond", Value: bson.D{
				{Key: "if", Value: isPermanent},
				{Key: "then", Value: "$$REMOVE"},
				{Key: "else", Value: bson.D{{Key: "$max", Value: bson.A{"$expires_at", exp}}}},
			}}}},
			{Key: "else", Value: exp},
		}}}
	}

	revokedAtExpr := bson.D{{Key: "$cond", Value: bson.D{
		{Key: "if", Value: isActive},
		{Key: "then", Value: bson.D{{Key: "$max", Value: bson.A{"$revoked_at", revokedAtUTC}}}},
		{Key: "else", Value: revokedAtUTC},
	}}}
	legacyRevokedAtNs := bson.D{{Key: "$cond", Value: bson.D{
		{Key: "if", Value: bson.D{{Key: "$eq", Value: bson.A{bson.D{{Key: "$type", Value: "$revoked_at"}}, "date"}}}},
		{Key: "then", Value: bson.D{{Key: "$multiply", Value: bson.A{
			bson.D{{Key: "$toLong", Value: "$revoked_at"}},
			int64(time.Millisecond),
		}}}},
		{Key: "else", Value: int64(0)},
	}}}
	revokedAtNsExpr := bson.D{{Key: "$cond", Value: bson.D{
		{Key: "if", Value: isActive},
		{Key: "then", Value: bson.D{{Key: "$max", Value: bson.A{
			bson.D{{Key: "$ifNull", Value: bson.A{"$revoked_at_ns", legacyRevokedAtNs}}},
			revokedAtNs,
		}}}},
		{Key: "else", Value: revokedAtNs},
	}}}

	return bson.A{bson.D{{Key: "$set", Value: bson.D{
		{Key: "kind", Value: bsonLiteral(string(kind))},
		{Key: "id", Value: bsonLiteral(key)},
		{Key: "revoked_at", Value: revokedAtExpr},
		{Key: "revoked_at_ns", Value: revokedAtNsExpr},
		{Key: "expires_at", Value: expiresExpr},
		{Key: "updated_at", Value: nowExpr},
	}}}}
}

func (s *RevocationStore) upsertRevocation(ctx context.Context, kind revocation.Kind, key string, revokedAt, expiresAt, now time.Time) error {
	if !expiresAt.IsZero() && !expiresAt.After(now) {
		return s.deleteIfExpired(ctx, kind, key, now)
	}
	filter := bson.D{{Key: "kind", Value: string(kind)}, {Key: "id", Value: key}}
	update := s.buildRevocationPipeline(kind, key, revokedAt, expiresAt, now)
	var err error
	for attempt := range maxRevocationUpsertAttempts {
		if attempt > 0 {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
		}
		_, err = s.c.updateOne(ctx, filter, update, true)
		if err == nil {
			return nil
		}
		if !IsDuplicateKey(err) {
			break
		}
	}
	return fmt.Errorf("mongo: failed to record revocation: %w", err)
}
