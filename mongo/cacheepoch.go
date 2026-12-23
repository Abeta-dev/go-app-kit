package mongo

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/abeta-dev/go-libs/cacheepoch"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

const (
	// DefaultCacheEpochCollection is the conventional collection name for cache-eviction epoch counters.
	DefaultCacheEpochCollection = "cache_epochs"

	cacheEpochGlobalID   = "global"
	cacheEpochUserPrefix = "user:"
)

var (
	// ErrEmptyUserID is aliased to cacheepoch.ErrEmptyUserID and returned by
	// CacheEpochStore.BumpUser when userID is empty or whitespace.
	ErrEmptyUserID = cacheepoch.ErrEmptyUserID
	// ErrInvalidUserID is returned by CacheEpochStore operations when userID contains control or format characters.
	ErrInvalidUserID = errors.New("mongo: user ID contains invalid characters")
	// ErrCorruptCacheEpoch is returned by BumpGlobal or BumpUser if MongoDB returns no post-image
	// or a non-positive epoch counter after an atomic increment.
	ErrCorruptCacheEpoch = errors.New("mongo: cache epoch counter is missing or non-positive after increment")
)

// CacheEpochStore tracks monotonic global and per-user cache-eviction generation counters
// in MongoDB, keyed by _id = "global" and _id = "user:" + userID. Increments use atomic
// FindOneAndUpdate ($inc: {epoch: 1}, upsert: true, ReturnDocument: After) with bounded
// context-aware SERVER-14322 retry on concurrent first-insert races and MongoDB server
// $currentDate timestamps by default.
type CacheEpochStore struct {
	c   collection
	now func() time.Time
}

var _ cacheepoch.Store = (*CacheEpochStore)(nil)

// CacheEpochOption configures a CacheEpochStore.
type CacheEpochOption func(*CacheEpochStore)

// WithCacheEpochClock overrides the clock used to stamp UpdatedAt on BumpGlobal and BumpUser
// (deterministic tests). When unset, MongoDB server time ($currentDate) is used.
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
	s := &CacheEpochStore{c: c}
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

func safeUint64Epoch(v int64) uint64 {
	if v <= 0 {
		return 0
	}
	return uint64(v)
}

func normalizeCacheEpochUserID(raw string, allowEmpty bool) (string, error) {
	uid := strings.TrimSpace(raw)
	if uid == "" {
		if allowEmpty {
			return "", nil
		}
		return "", ErrEmptyUserID
	}
	if strings.ContainsFunc(uid, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf)
	}) {
		return "", ErrInvalidUserID
	}
	return uid, nil
}

func (s *CacheEpochStore) bump(ctx context.Context, docID string) (uint64, error) {
	filter := bson.D{{Key: "_id", Value: docID}}
	update := bson.D{
		{Key: "$inc", Value: bson.D{{Key: "epoch", Value: int64(1)}}},
	}
	if s.now != nil {
		update = append(update, bson.E{Key: "$set", Value: bson.D{{Key: "updated_at", Value: s.now().UTC()}}})
	} else {
		update = append(update, bson.E{Key: "$currentDate", Value: bson.D{{Key: "updated_at", Value: true}}})
	}
	var doc cacheEpochDoc
	var found bool
	err := retryDuplicateKey(ctx, defaultUpsertRetryAttempts, func() error {
		var fErr error
		found, fErr = s.c.findOneAndUpsert(ctx, filter, update, &doc)
		return fErr
	})
	if err != nil {
		return 0, fmt.Errorf("mongo: failed to bump cache epoch: %w", err)
	}
	if !found || doc.Epoch <= 0 {
		return 0, ErrCorruptCacheEpoch
	}
	return uint64(doc.Epoch), nil
}

// BumpGlobal atomically increments and returns the global cache-eviction epoch counter.
func (s *CacheEpochStore) BumpGlobal(ctx context.Context) (uint64, error) {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return 0, err
	}
	return s.bump(ctx, cacheEpochGlobalID)
}

// BumpUser atomically increments and returns the cache-eviction epoch counter for userID.
func (s *CacheEpochStore) BumpUser(ctx context.Context, userID string) (uint64, error) {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return 0, err
	}
	uid, err := normalizeCacheEpochUserID(userID, false)
	if err != nil {
		return 0, err
	}
	return s.bump(ctx, cacheEpochUserPrefix+uid)
}

// ReadEpochs loads the global and optional per-user cache-eviction epochs in a single
// query. Missing documents yield 0, and a blank userID queries only the global epoch.
func (s *CacheEpochStore) ReadEpochs(ctx context.Context, userID string) (globalEpoch, userEpoch uint64, err error) {
	if err := checkStoreReady(ctx, s != nil && s.c != nil); err != nil {
		return 0, 0, err
	}
	uid, err := normalizeCacheEpochUserID(userID, true)
	if err != nil {
		return 0, 0, err
	}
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
