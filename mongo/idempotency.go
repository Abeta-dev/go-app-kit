package mongo

import (
	"context"
	"fmt"
	"time"

	"github.com/abeta-dev/go-libs/idempotency"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

// DefaultIdempotencyCollection is the conventional collection name for idempotency records.
const DefaultIdempotencyCollection = "idempotency_keys"

// IdempotencyStore is a MongoDB-backed idempotency.Store. The two-phase lock is a
// unique-_id insert, so exactly one concurrent caller wins across all replicas.
// Expired in-progress locks and expired cached responses are taken over atomically,
// and a TTL index on expires_at garbage-collects abandoned records.
type IdempotencyStore struct {
	c           collection
	lockTTL     time.Duration
	responseTTL time.Duration
	now         func() time.Time
}

var _ idempotency.Store = (*IdempotencyStore)(nil)

// IdempotencyOption configures an IdempotencyStore.
type IdempotencyOption func(*IdempotencyStore)

// WithIdempotencyLockTTL bounds how long an IN_PROGRESS lock is honoured (0 = forever).
func WithIdempotencyLockTTL(ttl time.Duration) IdempotencyOption {
	return func(s *IdempotencyStore) { s.lockTTL = ttl }
}

// WithIdempotencyResponseTTL bounds how long a COMPLETED response is replayed (0 = forever).
func WithIdempotencyResponseTTL(ttl time.Duration) IdempotencyOption {
	return func(s *IdempotencyStore) { s.responseTTL = ttl }
}

// WithIdempotencyClock overrides the store clock (deterministic tests).
func WithIdempotencyClock(now func() time.Time) IdempotencyOption {
	return func(s *IdempotencyStore) {
		if now != nil {
			s.now = now
		}
	}
}

// NewIdempotencyStore builds an IdempotencyStore over coll.
func NewIdempotencyStore(coll *mdb.Collection, opts ...IdempotencyOption) (*IdempotencyStore, error) {
	c, err := newDriverCollection(coll)
	if err != nil {
		return nil, err
	}
	return newIdempotencyStore(c, opts...), nil
}

func newIdempotencyStore(c collection, opts ...IdempotencyOption) *IdempotencyStore {
	s := &IdempotencyStore{c: c, now: time.Now}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// EnsureIdempotencyIndexes creates the TTL index that evicts expired records.
func EnsureIdempotencyIndexes(ctx context.Context, coll *mdb.Collection) error {
	zero := int32(0)
	return ensureIndexes(ctx, coll, []indexSpec{{Keys: bson.D{{Key: "expires_at", Value: 1}}, TTLSeconds: &zero}})
}

type responseDoc struct {
	StatusCode int                 `bson:"status_code"`
	Headers    map[string][]string `bson:"headers,omitempty"`
	Body       []byte              `bson:"body,omitempty"`
}

type idempotencyDoc struct {
	Key       string       `bson:"_id"`
	Status    string       `bson:"status"`
	Response  *responseDoc `bson:"response,omitempty"`
	UpdatedAt time.Time    `bson:"updated_at"`
	ExpiresAt *time.Time   `bson:"expires_at,omitempty"`
}

func (d idempotencyDoc) record() *idempotency.Record {
	rec := &idempotency.Record{Status: idempotency.Status(d.Status)}
	if d.Response != nil {
		rec.Response = &idempotency.Response{StatusCode: d.Response.StatusCode, Headers: d.Response.Headers, Body: d.Response.Body}
	}
	return rec
}

func (s *IdempotencyStore) expiry(now time.Time, ttl time.Duration) *time.Time {
	if ttl <= 0 {
		return nil
	}
	t := now.Add(ttl)
	return &t
}

// maxLockAttempts bounds the insert/takeover/read loop when concurrent deletes race the lookup.
const maxLockAttempts = 3

// Lock starts an idempotent operation. It returns (false, nil, nil) when the caller now
// owns the key, and (true, record, nil) when a live record already exists.
func (s *IdempotencyStore) Lock(ctx context.Context, key string) (bool, *idempotency.Record, error) {
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	for range maxLockAttempts {
		now := s.now().UTC()
		expires := s.expiry(now, s.lockTTL)
		err := s.c.insertOne(ctx, idempotencyDoc{Key: key, Status: string(idempotency.StatusInProgress), UpdatedAt: now, ExpiresAt: expires})
		if err == nil {
			return false, nil, nil
		}
		if !isDuplicateKey(err) {
			return false, nil, fmt.Errorf("mongo: failed to lock idempotency key: %w", err)
		}

		took, err := s.takeOver(ctx, key, now, expires)
		if err != nil {
			return false, nil, err
		}
		if took {
			return false, nil, nil
		}

		var doc idempotencyDoc
		found, err := s.c.findOne(ctx, bson.D{{Key: "_id", Value: key}}, nil, &doc)
		if err != nil {
			return false, nil, fmt.Errorf("mongo: failed to read idempotency record: %w", err)
		}
		if found {
			return true, doc.record(), nil
		}
	}
	return false, nil, fmt.Errorf("mongo: idempotency key %q is contended; retry", key)
}

// takeOver atomically re-locks a record whose lock or cached response has expired.
func (s *IdempotencyStore) takeOver(ctx context.Context, key string, now time.Time, expires *time.Time) (bool, error) {
	set := bson.D{
		{Key: "status", Value: string(idempotency.StatusInProgress)},
		{Key: "updated_at", Value: now},
	}
	unset := bson.D{{Key: "response", Value: ""}}
	if expires != nil {
		set = append(set, bson.E{Key: "expires_at", Value: *expires})
	} else {
		unset = append(unset, bson.E{Key: "expires_at", Value: ""})
	}
	filter := bson.D{{Key: "_id", Value: key}, {Key: "expires_at", Value: bson.D{{Key: "$lte", Value: now}}}}
	var doc idempotencyDoc
	found, err := s.c.findOneAndUpdate(ctx, filter, bson.D{{Key: "$set", Value: set}, {Key: "$unset", Value: unset}}, nil, &doc)
	if err != nil {
		return false, fmt.Errorf("mongo: failed to take over expired idempotency key: %w", err)
	}
	return found, nil
}

// Save marks the operation COMPLETED and stores its response.
func (s *IdempotencyStore) Save(ctx context.Context, key string, response idempotency.Response) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now := s.now().UTC()
	set := bson.D{
		{Key: "status", Value: string(idempotency.StatusCompleted)},
		{Key: "response", Value: responseDoc{StatusCode: response.StatusCode, Headers: response.Headers, Body: response.Body}},
		{Key: "updated_at", Value: now},
	}
	var update bson.D
	if expires := s.expiry(now, s.responseTTL); expires != nil {
		set = append(set, bson.E{Key: "expires_at", Value: *expires})
		update = bson.D{{Key: "$set", Value: set}}
	} else {
		update = bson.D{{Key: "$set", Value: set}, {Key: "$unset", Value: bson.D{{Key: "expires_at", Value: ""}}}}
	}
	if _, err := s.c.updateOne(ctx, bson.D{{Key: "_id", Value: key}}, update, true); err != nil {
		return fmt.Errorf("mongo: failed to save idempotency response: %w", err)
	}
	return nil
}

// Unlock removes an IN_PROGRESS lock so the operation can be retried; COMPLETED records are untouched.
func (s *IdempotencyStore) Unlock(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	filter := bson.D{{Key: "_id", Value: key}, {Key: "status", Value: string(idempotency.StatusInProgress)}}
	if _, err := s.c.deleteOne(ctx, filter); err != nil {
		return fmt.Errorf("mongo: failed to unlock idempotency key: %w", err)
	}
	return nil
}

// Delete removes the record regardless of status.
func (s *IdempotencyStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := s.c.deleteOne(ctx, bson.D{{Key: "_id", Value: key}}); err != nil {
		return fmt.Errorf("mongo: failed to delete idempotency key: %w", err)
	}
	return nil
}
