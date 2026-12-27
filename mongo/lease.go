package mongo

import (
	"context"
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/scheduler"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

// DefaultLeaseCollection is the conventional collection name for scheduler leases.
const DefaultLeaseCollection = "scheduler_leases"

// LeaseStore is a MongoDB-backed scheduler.LeaseStore and scheduler.LeaseRenewer.
// Each job owns exactly one document keyed by job name, so acquisition is a single
// atomic conditional upsert and is safe across any number of replicas.
type LeaseStore struct {
	c   collection
	now func() time.Time
}

var (
	_ scheduler.LeaseStore   = (*LeaseStore)(nil)
	_ scheduler.LeaseRenewer = (*LeaseStore)(nil)
)

// LeaseOption configures a LeaseStore.
type LeaseOption func(*LeaseStore)

// WithLeaseClock overrides the clock used by Renew (TryAcquire receives now from the scheduler).
func WithLeaseClock(now func() time.Time) LeaseOption {
	return func(s *LeaseStore) {
		if now != nil {
			s.now = now
		}
	}
}

// NewLeaseStore builds a LeaseStore over coll.
func NewLeaseStore(coll *mdb.Collection, opts ...LeaseOption) (*LeaseStore, error) {
	c, err := newDriverCollection(coll)
	if err != nil {
		return nil, err
	}
	return newLeaseStore(c, opts...), nil
}

func newLeaseStore(c collection, opts ...LeaseOption) *LeaseStore {
	s := &LeaseStore{c: c}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// EnsureLeaseIndexes creates the TTL index that garbage-collects abandoned leases.
func EnsureLeaseIndexes(ctx context.Context, coll *mdb.Collection) error {
	zero := int32(0)
	return ensureIndexes(ctx, coll, []indexSpec{{Keys: bson.D{{Key: "expires_at", Value: 1}}, TTLSeconds: &zero}})
}

func validate(ctx context.Context, job, node string, ttl time.Duration, needTTL bool) (name, holder string, err error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	name = strings.TrimSpace(job)
	if name == "" {
		return "", "", scheduler.ErrInvalidJobName
	}
	holder = strings.TrimSpace(node)
	if holder == "" {
		return "", "", scheduler.ErrEmptyNodeID
	}
	if needTTL && ttl <= 0 {
		return "", "", scheduler.ErrInvalidLeaseTTL
	}
	return name, holder, nil
}

// UsesServerClock reports whether lease expiry is judged by MongoDB server time
// ($$NOW), which is the case unless WithLeaseClock was set. The go-app-kit
// scheduler checks this (scheduler.ServerClockLeaseStore) and then passes a zero
// now to TryAcquire, so a node whose clock runs ahead cannot take over a lease
// that is still live by the server's clock.
func (s *LeaseStore) UsesServerClock() bool { return s.now == nil }

// TryAcquire acquires or re-acquires the job lease for nodeID until now+ttl.
// Positive sub-millisecond TTLs are rounded up to 1ms so BSON Date millisecond
// truncation never yields expires_at <= now. When now is zero, a configured clock
// is used or MongoDB server time ($$NOW / $dateAdd) is used when no clock is set.
// It returns (false, nil) when another node holds an unexpired lease.
func (s *LeaseStore) TryAcquire(ctx context.Context, jobName, nodeID string, now time.Time, ttl time.Duration) (bool, error) {
	name, holder, err := validate(ctx, jobName, nodeID, ttl, true)
	if err != nil {
		return false, err
	}
	if now.IsZero() {
		if s.now != nil {
			now = s.now()
		} else {
			return s.tryAcquireServerTime(ctx, name, holder, ttl)
		}
	}
	now = now.UTC()
	filter := bson.D{
		{Key: "_id", Value: name},
		{Key: "$or", Value: bson.A{
			bson.D{{Key: "expires_at", Value: bson.D{{Key: "$lte", Value: now}}}},
			bson.D{{Key: "node_id", Value: holder}},
		}},
	}
	update := bson.D{{Key: "$set", Value: bson.D{
		{Key: "node_id", Value: holder},
		{Key: "expires_at", Value: addTTL(now, ttl)},
	}}}
	if _, err := s.c.updateOne(ctx, filter, update, true); err != nil {
		if IsDuplicateKey(err) {
			// The upsert collided with another node's unexpired lease document.
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (s *LeaseStore) tryAcquireServerTime(ctx context.Context, name, holder string, ttl time.Duration) (bool, error) {
	pipeline := bson.A{bson.D{{Key: "$set", Value: bson.D{
		{Key: "node_id", Value: bsonLiteral(holder)},
		{Key: "expires_at", Value: serverDateAddExpr(ttl)},
	}}}}
	// Step 1: Take over an expired lease or renew our own lease using server $$NOW.
	// ($expr cannot be combined with upsert:true in MongoDB.)
	reclaimFilter := bson.D{
		{Key: "_id", Value: name},
		{Key: "$or", Value: bson.A{
			bson.D{
				{Key: "expires_at", Value: bson.D{{Key: "$type", Value: "date"}}},
				serverExprCmp("$lte", "expires_at"),
			},
			bson.D{{Key: "node_id", Value: holder}},
		}},
	}
	matched, err := s.c.updateOne(ctx, reclaimFilter, pipeline, false)
	if err != nil {
		return false, err
	}
	if matched > 0 {
		return true, nil
	}
	// Step 2: Insert a fresh lease document if absent (or collide E11000 on live foreign lease).
	insertFilter := bson.D{{Key: "_id", Value: name}, {Key: "node_id", Value: holder}}
	if _, err := s.c.updateOne(ctx, insertFilter, pipeline, true); err != nil {
		if IsDuplicateKey(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Renew extends an unexpired lease held by nodeID. When no custom clock is configured,
// comparisons and expiry computation use MongoDB server time ($$NOW / $dateAdd).
// It returns (false, nil) when the lease expired or moved to another node so the
// scheduler can cancel the running job.
func (s *LeaseStore) Renew(ctx context.Context, jobName, nodeID string, ttl time.Duration) (bool, error) {
	name, holder, err := validate(ctx, jobName, nodeID, ttl, true)
	if err != nil {
		return false, err
	}
	var filter, update any
	if s.now != nil {
		now := s.now().UTC()
		filter = bson.D{
			{Key: "_id", Value: name},
			{Key: "node_id", Value: holder},
			{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: now}}},
		}
		update = bson.D{{Key: "$set", Value: bson.D{{Key: "expires_at", Value: addTTL(now, ttl)}}}}
	} else {
		filter = bson.D{
			{Key: "_id", Value: name},
			{Key: "node_id", Value: holder},
			{Key: "expires_at", Value: bson.D{{Key: "$type", Value: "date"}}},
			serverExprCmp("$gt", "expires_at"),
		}
		update = bson.A{bson.D{{Key: "$set", Value: bson.D{{Key: "expires_at", Value: serverDateAddExpr(ttl)}}}}}
	}
	matched, err := s.c.updateOne(ctx, filter, update, false)
	if err != nil {
		return false, err
	}
	return matched > 0, nil
}

// Release relinquishes the lease when it is held by nodeID; it is a no-op otherwise.
func (s *LeaseStore) Release(ctx context.Context, jobName, nodeID string) error {
	name, holder, err := validate(ctx, jobName, nodeID, 0, false)
	if err != nil {
		return err
	}
	_, err = s.c.deleteOne(ctx, bson.D{{Key: "_id", Value: name}, {Key: "node_id", Value: holder}})
	return err
}
