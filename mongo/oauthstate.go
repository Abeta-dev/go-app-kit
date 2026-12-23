package mongo

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/abeta-dev/go-libs/oauthstate"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

// DefaultOAuthStateCollection is the conventional collection name for OAuth state records.
const DefaultOAuthStateCollection = "oauth_states"

var (
	// ErrEmptyOAuthState is aliased to oauthstate.ErrEmptyState and returned when an OAuth
	// state token is empty or whitespace.
	ErrEmptyOAuthState = oauthstate.ErrEmptyState
	// ErrInvalidOAuthStateTTL is aliased to oauthstate.ErrInvalidTTL and returned by
	// OAuthStateStore.Save when ttl is non-positive.
	ErrInvalidOAuthStateTTL = oauthstate.ErrInvalidTTL
	// ErrOAuthStateExists is returned by OAuthStateStore.Save when a state token collides with an existing entry.
	ErrOAuthStateExists = errors.New("mongo: oauth state already exists")
	// ErrOAuthStateNotFound is aliased to oauthstate.ErrStateNotFound and returned by
	// OAuthStateStore.Consume when the state is missing, expired, or already consumed.
	ErrOAuthStateNotFound = oauthstate.ErrStateNotFound
)

// OAuthStateStore persists single-use, TTL-enforced OAuth CSRF state tokens in MongoDB.
// Raw state tokens are never stored at rest: only their lowercase hex SHA-256 digest is
// persisted as _id. When no custom clock is configured, Save and Consume use MongoDB server
// time ($$NOW / $dateAdd) so multi-replica clock skew cannot extend or truncate state TTLs.
// Consume performs an atomic FindOneAndDelete filtered by _id, BSON date type on expires_at,
// and expires_at > now so concurrent replays cannot redeem the same state twice, while a TTL
// index on expires_at (expireAfterSeconds: 0) garbage-collects abandoned entries.
type OAuthStateStore struct {
	c   collection
	now func() time.Time
}

var _ oauthstate.StateStore = (*OAuthStateStore)(nil)

// OAuthStateOption configures an OAuthStateStore.
type OAuthStateOption func(*OAuthStateStore)

// WithOAuthStateClock overrides the clock used for CreatedAt, ExpiresAt, and expiry checks
// (deterministic tests). When unset, MongoDB server time ($$NOW / $dateAdd) is used.
func WithOAuthStateClock(now func() time.Time) OAuthStateOption {
	return func(s *OAuthStateStore) {
		if now != nil {
			s.now = now
		}
	}
}

// NewOAuthStateStore builds an OAuthStateStore over coll.
func NewOAuthStateStore(coll *mdb.Collection, opts ...OAuthStateOption) (*OAuthStateStore, error) {
	c, err := newDriverCollection(coll)
	if err != nil {
		return nil, err
	}
	return newOAuthStateStore(c, opts...), nil
}

func newOAuthStateStore(c collection, opts ...OAuthStateOption) *OAuthStateStore {
	s := &OAuthStateStore{c: c}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func oauthStateIndexSpecs() []indexSpec {
	zero := int32(0)
	return []indexSpec{
		{Keys: bson.D{{Key: "expires_at", Value: 1}}, TTLSeconds: &zero},
	}
}

// EnsureOAuthStateIndexes creates the expireAfterSeconds: 0 TTL index on expires_at idempotently.
func EnsureOAuthStateIndexes(ctx context.Context, coll *mdb.Collection) error {
	return ensureIndexes(ctx, coll, oauthStateIndexSpecs())
}

// EnsureIndexes creates the expireAfterSeconds: 0 TTL index on expires_at idempotently.
func (s *OAuthStateStore) EnsureIndexes(ctx context.Context) error {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return err
	}
	return s.c.createIndexes(ctx, oauthStateIndexSpecs())
}

type oauthStateDoc struct {
	ID        string    `bson:"_id"`
	Payload   []byte    `bson:"payload,omitempty"`
	CreatedAt time.Time `bson:"created_at"`
	ExpiresAt time.Time `bson:"expires_at"`
}

func hashOAuthState(rawState string) (string, error) {
	trimmed := strings.TrimSpace(rawState)
	if trimmed == "" {
		return "", ErrEmptyOAuthState
	}
	return oauthstate.HashState(trimmed), nil
}

// Save stores payload indexed by the SHA-256 hex digest of rawState for ttl.
// Positive sub-millisecond TTLs are rounded up to whole milliseconds so BSON Date
// truncation never yields expires_at <= created_at. When no custom clock is configured,
// created_at and expires_at are computed on the MongoDB server via $$NOW / $dateAdd.
// Duplicate state tokens fail closed with ErrOAuthStateExists without leaking raw token material.
func (s *OAuthStateStore) Save(ctx context.Context, rawState string, payload []byte, ttl time.Duration) error {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return err
	}
	digest, err := hashOAuthState(rawState)
	if err != nil {
		return err
	}
	if ttl <= 0 {
		return ErrInvalidOAuthStateTTL
	}
	if s.now != nil {
		now := s.now().UTC()
		doc := oauthStateDoc{
			ID:        digest,
			Payload:   slices.Clone(payload),
			CreatedAt: now,
			ExpiresAt: addTTL(now, ttl),
		}
		err = s.c.insertOne(ctx, doc)
	} else {
		filter := bson.D{
			{Key: "_id", Value: digest},
			{Key: "created_at", Value: insertOnlyStatus},
		}
		setFields := bson.D{
			{Key: "created_at", Value: "$$NOW"},
			{Key: "expires_at", Value: serverDateAddExpr(ttl)},
		}
		if len(payload) > 0 {
			setFields = append(setFields, bson.E{Key: "payload", Value: bsonLiteral(slices.Clone(payload))})
		}
		update := bson.A{bson.D{{Key: "$set", Value: setFields}}}
		_, err = s.c.updateOne(ctx, filter, update, true)
	}
	if err != nil {
		if IsDuplicateKey(err) {
			return ErrOAuthStateExists
		}
		return fmt.Errorf("mongo: failed to save oauth state: %w", err)
	}
	return nil
}

// Consume atomically deletes and returns the payload for an active, unexpired state token.
// Enforces a BSON date type check on expires_at and evaluates expires_at > $$NOW on the server
// (or the injected clock when WithOAuthStateClock is set). Returns ErrOAuthStateNotFound when
// the token does not exist, has expired, has a non-date expires_at, or was already consumed.
func (s *OAuthStateStore) Consume(ctx context.Context, rawState string) ([]byte, error) {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return nil, err
	}
	digest, err := hashOAuthState(rawState)
	if err != nil {
		return nil, err
	}
	var filter bson.D
	if s.now != nil {
		filter = bson.D{
			{Key: "_id", Value: digest},
			{Key: "expires_at", Value: bson.D{
				{Key: "$type", Value: "date"},
				{Key: "$gt", Value: s.now().UTC()},
			}},
		}
	} else {
		filter = bson.D{
			{Key: "_id", Value: digest},
			{Key: "expires_at", Value: bson.D{{Key: "$type", Value: "date"}}},
			serverExprCmp("$gt", "expires_at"),
		}
	}
	var doc oauthStateDoc
	found, err := s.c.findOneAndDelete(ctx, filter, &doc)
	if err != nil {
		return nil, fmt.Errorf("mongo: failed to consume oauth state: %w", err)
	}
	if !found {
		return nil, ErrOAuthStateNotFound
	}
	return slices.Clone(doc.Payload), nil
}
