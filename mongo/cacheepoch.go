package mongo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

const (
	// DefaultCacheEpochCollection is the conventional collection name for cache-eviction epoch counters.
	DefaultCacheEpochCollection = "cache_epochs"

	cacheEpochGlobalID     = "global"
	cacheEpochUserPrefix   = "user:"
	maxCacheEpochUpsertTry = 3
)

// ErrEmptyUserID is returned by CacheEpochStore.BumpUser when userID is empty or whitespace.
var ErrEmptyUserID = errors.New("mongo: user ID must not be empty")

// CacheEpochStore tracks monotonic global and per-user cache-eviction generation counters
// in MongoDB, keyed by _id = "global" and _id = "user:" + userID. Increments use atomic
// FindOneAndUpdate ($inc: {epoch: 1}, upsert: true, ReturnDocument: After) with bounded
// context-aware SERVER-14322 retry on concurrent first-insert races.
type CacheEpochStore struct {
	c   collection
	now func() time.Time
}

// CacheEpochOption configures a CacheEpochStore.
type CacheEpochOption func(*CacheEpochStore)

// WithCacheEpochClock overrides the clock used to stamp UpdatedAt on BumpGlobal and BumpUser
// (deterministic tests). When unset, time.Now is used.
func WithCacheEpochClock(now func() time.Time) CacheEpochOption {
	return func(s *CacheEpochStore) {
		if now != nil {
			s.now = now
		}
	}
}

// NewCacheEpochStore builds a CacheEpochStore over coll.
func NewCacheEpochStore(coll *mdb.Collection, opts ...CacheEpochOption) (*CacheEpochStore, error) {
	c, err := newDriverCollection(coll)
	if err != nil {
		return nil, err
	}
	return newCacheEpochStore(c, opts...), nil
}

func newCacheEpochStore(c collection, opts ...CacheEpochOption) *CacheEpochStore {
	s := &CacheEpochStore{c: c, now: time.Now}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

type cacheEpochDoc struct {
	ID        string    `bson:"_id"`
	Epoch     int64     `bson:"epoch"`
	UpdatedAt time.Time `bson:"updated_at"`
}

func (s *CacheEpochStore) ready(ctx context.Context) error {
	if s == nil || s.c == nil {
		return ErrNilCollection
	}
	return ctx.Err()
}

func safeUint64Epoch(v int64) uint64 {
	if v <= 0 {
		return 0
	}
	return uint64(v)
}

func (s *CacheEpochStore) bump(ctx context.Context, docID string) (uint64, error) {
	filter := bson.D{{Key: "_id", Value: docID}}
	update := bson.D{
		{Key: "$inc", Value: bson.D{{Key: "epoch", Value: int64(1)}}},
		{Key: "$set", Value: bson.D{{Key: "updated_at", Value: s.now().UTC()}}},
	}
	var err error
	for attempt := range maxCacheEpochUpsertTry {
		if attempt > 0 {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return 0, ctxErr
			}
		}
		var doc cacheEpochDoc
		var found bool
		found, err = s.c.findOneAndUpsert(ctx, filter, update, &doc)
		if err == nil {
			if !found {
				return 0, errors.New("mongo: cache epoch upsert returned no document")
			}
			return safeUint64Epoch(doc.Epoch), nil
		}
		if !IsDuplicateKey(err) {
			break
		}
	}
	return 0, fmt.Errorf("mongo: failed to bump cache epoch: %w", err)
}

// BumpGlobal atomically increments and returns the global cache-eviction epoch counter.
func (s *CacheEpochStore) BumpGlobal(ctx context.Context) (uint64, error) {
	if err := s.ready(ctx); err != nil {
		return 0, err
	}
	return s.bump(ctx, cacheEpochGlobalID)
}

// BumpUser atomically increments and returns the cache-eviction epoch counter for userID.
func (s *CacheEpochStore) BumpUser(ctx context.Context, userID string) (uint64, error) {
	if err := s.ready(ctx); err != nil {
		return 0, err
	}
	uid := strings.TrimSpace(userID)
	if uid == "" {
		return 0, ErrEmptyUserID
	}
	return s.bump(ctx, cacheEpochUserPrefix+uid)
}

// ReadEpochs loads the global and optional per-user cache-eviction epochs in a single
// query. Missing documents yield 0, and a blank userID queries only the global epoch.
func (s *CacheEpochStore) ReadEpochs(ctx context.Context, userID string) (globalEpoch, userEpoch uint64, err error) {
	if err := s.ready(ctx); err != nil {
		return 0, 0, err
	}
	uid := strings.TrimSpace(userID)
	ids := bson.A{cacheEpochGlobalID}
	userDocID := ""
	if uid != "" {
		userDocID = cacheEpochUserPrefix + uid
		ids = append(ids, userDocID)
	}
	var docs []cacheEpochDoc
	filter := bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}}}
	if err := s.c.find(ctx, filter, nil, int64(len(ids)), &docs); err != nil {
		return 0, 0, fmt.Errorf("mongo: failed to read cache epochs: %w", err)
	}
	for _, doc := range docs {
		if doc.ID == cacheEpochGlobalID {
			globalEpoch = safeUint64Epoch(doc.Epoch)
		} else if userDocID != "" && doc.ID == userDocID {
			userEpoch = safeUint64Epoch(doc.Epoch)
		}
	}
	return globalEpoch, userEpoch, nil
}
