package mongo

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/abeta-dev/go-libs/idempotency"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

const (
	// DefaultIdempotencyCollection is the conventional collection name for idempotency records.
	DefaultIdempotencyCollection = "idempotency_keys"
	// DefaultLockTTL is the default lease duration for an in-progress idempotency lock (30s).
	DefaultLockTTL = idempotency.DefaultLockTTL
	// DefaultResponseTTL is the default retention period for a completed idempotency response (24h).
	DefaultResponseTTL = idempotency.DefaultResponseTTL

	// insertOnlyStatus is an unreachable sentinel status used in equality-filtered
	// upsert pipelines so insert-if-absent uses MongoDB server $$NOW and raises E11000
	// whenever any real IN_PROGRESS or COMPLETED document already exists for _id.
	insertOnlyStatus = "__insert_only__"
)

var (
	// ErrEmptyKey is returned by IdempotencyStore operations when key is empty or whitespace.
	ErrEmptyKey = errors.New("mongo: idempotency key must not be empty")
	// ErrInvalidTTL is returned by NewIdempotencyStore when a negative TTL is configured.
	ErrInvalidTTL = errors.New("mongo: idempotency TTL must not be negative")
	// ErrIdempotencyLockLost is returned by IdempotencyStore.Save when the key is no
	// longer in IN_PROGRESS state (expired and completed by another worker, or deleted).
	ErrIdempotencyLockLost = errors.New("mongo: idempotency key is not in progress")
	// ErrIdempotencyContended is returned by IdempotencyStore.Lock after exhausting retries
	// against concurrent deletes without leaking the caller's raw key.
	ErrIdempotencyContended = errors.New("mongo: idempotency key is contended; retry")
)

// IdempotencyStore is a MongoDB-backed idempotency.Store. The two-phase lock relies
// on the unique _id index so exactly one concurrent caller wins across all replicas.
// Expired in-progress locks and expired cached responses are taken over atomically,
// Save is fenced to IN_PROGRESS records, and a TTL index on expires_at garbage-collects
// expired records. When no custom clock is configured, lock/response timestamps and
// expiry comparisons use MongoDB server time ($$NOW / $dateAdd).
type IdempotencyStore struct {
	c           collection
	lockTTL     time.Duration
	responseTTL time.Duration
	now         func() time.Time
	initErr     error
}

var _ idempotency.Store = (*IdempotencyStore)(nil)

// IdempotencyOption configures an IdempotencyStore.
type IdempotencyOption func(*IdempotencyStore)

// WithIdempotencyLockTTL bounds how long an IN_PROGRESS lock is honoured (default DefaultLockTTL = 30s).
// A negative duration causes NewIdempotencyStore to return ErrInvalidTTL; zero retains DefaultLockTTL.
func WithIdempotencyLockTTL(ttl time.Duration) IdempotencyOption {
	return func(s *IdempotencyStore) {
		if ttl < 0 {
			s.initErr = ErrInvalidTTL
			return
		}
		if ttl > 0 {
			s.lockTTL = ttl
		}
	}
}

// WithIdempotencyResponseTTL bounds how long a COMPLETED response is replayed (default DefaultResponseTTL = 24h).
// A negative duration causes NewIdempotencyStore to return ErrInvalidTTL; zero retains DefaultResponseTTL.
func WithIdempotencyResponseTTL(ttl time.Duration) IdempotencyOption {
	return func(s *IdempotencyStore) {
		if ttl < 0 {
			s.initErr = ErrInvalidTTL
			return
		}
		if ttl > 0 {
			s.responseTTL = ttl
		}
	}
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
	return newIdempotencyStore(c, opts...)
}

func newIdempotencyStore(c collection, opts ...IdempotencyOption) (*IdempotencyStore, error) {
	s := &IdempotencyStore{
		c:           c,
		lockTTL:     DefaultLockTTL,
		responseTTL: DefaultResponseTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.initErr != nil {
		return nil, s.initErr
	}
	return s, nil
}

// EnsureIdempotencyIndexes creates the TTL index that evicts expired records.
func EnsureIdempotencyIndexes(ctx context.Context, coll *mdb.Collection) error {
	zero := int32(0)
	return ensureIndexes(ctx, coll, []indexSpec{{Keys: bson.D{{Key: "expires_at", Value: 1}}, TTLSeconds: &zero}})
}

// headerKV encodes an HTTP header entry as a BSON document array element instead of
// a raw BSON map key so RFC 9110 header names beginning with "$" or containing "."
// never trigger MongoDB Error 52 (DollarPrefixedFieldName).
type headerKV struct {
	Name   string   `bson:"name"`
	Values []string `bson:"values,omitempty"`
}

type responseDoc struct {
	StatusCode int        `bson:"status_code"`
	Headers    []headerKV `bson:"headers,omitempty"`
	Body       []byte     `bson:"body,omitempty"`
}

type idempotencyDoc struct {
	Key       string       `bson:"_id"`
	Status    string       `bson:"status"`
	Response  *responseDoc `bson:"response,omitempty"`
	UpdatedAt time.Time    `bson:"updated_at"`
	ExpiresAt *time.Time   `bson:"expires_at,omitempty"`
}

func encodeHeaders(h map[string][]string) []headerKV {
	if len(h) == 0 {
		return nil
	}
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make([]headerKV, 0, len(names))
	for _, name := range names {
		out = append(out, headerKV{Name: name, Values: slices.Clone(h[name])})
	}
	return out
}

func decodeHeaders(kvs []headerKV) map[string][]string {
	if len(kvs) == 0 {
		return nil
	}
	out := make(map[string][]string, len(kvs))
	for _, kv := range kvs {
		out[kv.Name] = slices.Clone(kv.Values)
	}
	return out
}

func encodeResponse(r idempotency.Response) responseDoc {
	return responseDoc{
		StatusCode: r.StatusCode,
		Headers:    encodeHeaders(r.Headers),
		Body:       slices.Clone(r.Body),
	}
}

func (d idempotencyDoc) record() *idempotency.Record {
	rec := &idempotency.Record{Status: idempotency.Status(d.Status)}
	if d.Response != nil {
		rec.Response = &idempotency.Response{
			StatusCode: d.Response.StatusCode,
			Headers:    decodeHeaders(d.Response.Headers),
			Body:       slices.Clone(d.Response.Body),
		}
	}
	return rec
}

func normalizeIdempotencyKey(key string) (string, error) {
	k := strings.TrimSpace(key)
	if k == "" {
		return "", ErrEmptyKey
	}
	return k, nil
}

// maxLockAttempts bounds the insert/takeover/read loop when concurrent deletes race the lookup.
const maxLockAttempts = 3

// Lock starts an idempotent operation. It returns (false, nil, nil) when the caller now
// owns the key, and (true, record, nil) when a live record already exists.
func (s *IdempotencyStore) Lock(ctx context.Context, key string) (bool, *idempotency.Record, error) {
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	k, err := normalizeIdempotencyKey(key)
	if err != nil {
		return false, nil, err
	}
	for range maxLockAttempts {
		err = s.insertLock(ctx, k)
		if err == nil {
			return false, nil, nil
		}
		if !isDuplicateKey(err) {
			return false, nil, fmt.Errorf("mongo: failed to lock idempotency key: %w", err)
		}

		took, err := s.takeOver(ctx, k)
		if err != nil {
			return false, nil, err
		}
		if took {
			return false, nil, nil
		}

		var doc idempotencyDoc
		found, err := s.c.findOne(ctx, bson.D{{Key: "_id", Value: k}}, nil, &doc)
		if err != nil {
			return false, nil, fmt.Errorf("mongo: failed to read idempotency record: %w", err)
		}
		if found {
			return true, doc.record(), nil
		}
	}
	return false, nil, ErrIdempotencyContended
}

func (s *IdempotencyStore) insertLock(ctx context.Context, key string) error {
	if s.now != nil {
		now := s.now().UTC()
		expires := addTTL(now, s.lockTTL)
		return s.c.insertOne(ctx, idempotencyDoc{
			Key:       key,
			Status:    string(idempotency.StatusInProgress),
			UpdatedAt: now,
			ExpiresAt: &expires,
		})
	}
	filter := bson.D{{Key: "_id", Value: key}, {Key: "status", Value: insertOnlyStatus}}
	update := bson.A{bson.D{{Key: "$set", Value: bson.D{
		{Key: "status", Value: string(idempotency.StatusInProgress)},
		{Key: "updated_at", Value: "$$NOW"},
		{Key: "expires_at", Value: serverDateAddExpr(s.lockTTL)},
	}}}}
	_, err := s.c.updateOne(ctx, filter, update, true)
	return err
}

// takeOver atomically re-locks a record whose lock or cached response has expired.
func (s *IdempotencyStore) takeOver(ctx context.Context, key string) (bool, error) {
	var filter, update any
	if s.now != nil {
		now := s.now().UTC()
		filter = bson.D{
			{Key: "_id", Value: key},
			{Key: "expires_at", Value: bson.D{{Key: "$lte", Value: now}}},
		}
		update = bson.D{
			{Key: "$set", Value: bson.D{
				{Key: "status", Value: string(idempotency.StatusInProgress)},
				{Key: "updated_at", Value: now},
				{Key: "expires_at", Value: addTTL(now, s.lockTTL)},
			}},
			{Key: "$unset", Value: bson.D{{Key: "response", Value: ""}}},
		}
	} else {
		filter = bson.D{
			{Key: "_id", Value: key},
			{Key: "expires_at", Value: bson.D{{Key: "$type", Value: "date"}}},
			serverExprCmp("$lte", "expires_at"),
		}
		update = bson.A{
			bson.D{{Key: "$set", Value: bson.D{
				{Key: "status", Value: string(idempotency.StatusInProgress)},
				{Key: "updated_at", Value: "$$NOW"},
				{Key: "expires_at", Value: serverDateAddExpr(s.lockTTL)},
			}}},
			bson.D{{Key: "$unset", Value: "response"}},
		}
	}
	var doc idempotencyDoc
	found, err := s.c.findOneAndUpdate(ctx, filter, update, nil, &doc)
	if err != nil {
		return false, fmt.Errorf("mongo: failed to take over expired idempotency key: %w", err)
	}
	return found, nil
}

// Save atomically transitions an IN_PROGRESS record to COMPLETED and stores its response.
// Returns ErrIdempotencyLockLost if the key was already completed by another worker or deleted.
func (s *IdempotencyStore) Save(ctx context.Context, key string, response idempotency.Response) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	k, err := normalizeIdempotencyKey(key)
	if err != nil {
		return err
	}
	respDoc := encodeResponse(response)
	filter := bson.D{
		{Key: "_id", Value: k},
		{Key: "status", Value: string(idempotency.StatusInProgress)},
	}
	var update any
	if s.now != nil {
		now := s.now().UTC()
		update = bson.D{{Key: "$set", Value: bson.D{
			{Key: "status", Value: string(idempotency.StatusCompleted)},
			{Key: "response", Value: respDoc},
			{Key: "updated_at", Value: now},
			{Key: "expires_at", Value: addTTL(now, s.responseTTL)},
		}}}
	} else {
		update = bson.A{bson.D{{Key: "$set", Value: bson.D{
			{Key: "status", Value: string(idempotency.StatusCompleted)},
			{Key: "response", Value: bsonLiteral(respDoc)},
			{Key: "updated_at", Value: "$$NOW"},
			{Key: "expires_at", Value: serverDateAddExpr(s.responseTTL)},
		}}}}
	}
	matched, err := s.c.updateOne(ctx, filter, update, false)
	if err != nil {
		return fmt.Errorf("mongo: failed to save idempotency response: %w", err)
	}
	if matched == 0 {
		return ErrIdempotencyLockLost
	}
	return nil
}

// Unlock removes an IN_PROGRESS lock so the operation can be retried; COMPLETED records are untouched.
func (s *IdempotencyStore) Unlock(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	k, err := normalizeIdempotencyKey(key)
	if err != nil {
		return err
	}
	filter := bson.D{{Key: "_id", Value: k}, {Key: "status", Value: string(idempotency.StatusInProgress)}}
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
	k, err := normalizeIdempotencyKey(key)
	if err != nil {
		return err
	}
	if _, err := s.c.deleteOne(ctx, bson.D{{Key: "_id", Value: k}}); err != nil {
		return fmt.Errorf("mongo: failed to delete idempotency key: %w", err)
	}
	return nil
}
