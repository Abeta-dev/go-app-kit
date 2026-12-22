package mongo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

// DefaultOAuthStateCollection is the conventional collection name for OAuth state records.
const DefaultOAuthStateCollection = "oauth_states"

var (
	// ErrEmptyOAuthState is returned when an OAuth state token is empty or whitespace.
	ErrEmptyOAuthState = errors.New("mongo: oauth state must not be empty")
	// ErrInvalidOAuthStateTTL is returned by OAuthStateStore.Save when ttl is non-positive.
	ErrInvalidOAuthStateTTL = errors.New("mongo: oauth state TTL must be positive")
	// ErrOAuthStateExists is returned by OAuthStateStore.Save when a state token collides with an existing entry.
	ErrOAuthStateExists = errors.New("mongo: oauth state already exists")
	// ErrOAuthStateNotFound is returned by OAuthStateStore.Consume when the state is missing, expired, or already consumed.
	ErrOAuthStateNotFound = errors.New("mongo: oauth state not found or expired")
)

// OAuthStateStore persists single-use, TTL-enforced OAuth CSRF state tokens in MongoDB.
// Raw state tokens are never stored at rest: only their lowercase hex SHA-256 digest is
// persisted as _id. Consume performs an atomic FindOneAndDelete filtered by _id and
// expires_at > now so concurrent replays cannot redeem the same state twice, while a TTL
// index on expires_at (expireAfterSeconds: 0) garbage-collects abandoned entries.
type OAuthStateStore struct {
	c   collection
	now func() time.Time
}

// OAuthStateOption configures an OAuthStateStore.
type OAuthStateOption func(*OAuthStateStore)

// WithOAuthStateClock overrides the clock used for CreatedAt, ExpiresAt, and expiry checks
// (deterministic tests). When unset, time.Now is used.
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
	s := &OAuthStateStore{c: c, now: time.Now}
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
	if err := s.ready(ctx); err != nil {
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

func (s *OAuthStateStore) ready(ctx context.Context) error {
	if s == nil || s.c == nil {
		return ErrNilCollection
	}
	return ctx.Err()
}

func hashOAuthState(rawState string) (string, error) {
	trimmed := strings.TrimSpace(rawState)
	if trimmed == "" {
		return "", ErrEmptyOAuthState
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:]), nil
}

// Save stores payload indexed by the SHA-256 hex digest of rawState for ttl.
// Positive sub-millisecond TTLs are rounded up to whole milliseconds so BSON Date
// truncation never yields expires_at <= created_at. Duplicate state tokens fail closed
// with ErrOAuthStateExists without leaking raw token material.
func (s *OAuthStateStore) Save(ctx context.Context, rawState string, payload []byte, ttl time.Duration) error {
	if err := s.ready(ctx); err != nil {
		return err
	}
	digest, err := hashOAuthState(rawState)
	if err != nil {
		return err
	}
	if ttl <= 0 {
		return ErrInvalidOAuthStateTTL
	}
	now := s.now().UTC()
	doc := oauthStateDoc{
		ID:        digest,
		Payload:   slices.Clone(payload),
		CreatedAt: now,
		ExpiresAt: addTTL(now, ttl),
	}
	if err := s.c.insertOne(ctx, doc); err != nil {
		if IsDuplicateKey(err) {
			return ErrOAuthStateExists
		}
		return fmt.Errorf("mongo: failed to save oauth state: %w", err)
	}
	return nil
}

// Consume atomically deletes and returns the payload for an active, unexpired state token.
// Returns ErrOAuthStateNotFound when the token does not exist, has expired, or was already consumed.
func (s *OAuthStateStore) Consume(ctx context.Context, rawState string) ([]byte, error) {
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	digest, err := hashOAuthState(rawState)
	if err != nil {
		return nil, err
	}
	filter := bson.D{
		{Key: "_id", Value: digest},
		{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: s.now().UTC()}}},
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
