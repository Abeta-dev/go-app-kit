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
	s := &LeaseStore{c: c, now: time.Now}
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

// TryAcquire acquires or re-acquires the job lease for nodeID until now+ttl.
// It returns (false, nil) when another node holds an unexpired lease.
func (s *LeaseStore) TryAcquire(ctx context.Context, jobName, nodeID string, now time.Time, ttl time.Duration) (bool, error) {
	name, holder, err := validate(ctx, jobName, nodeID, ttl, true)
	if err != nil {
		return false, err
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
		{Key: "expires_at", Value: now.Add(ttl)},
	}}}
	if _, err := s.c.updateOne(ctx, filter, update, true); err != nil {
		if isDuplicateKey(err) {
			// The upsert collided with another node's unexpired lease document.
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Renew extends an unexpired lease held by nodeID. It returns (false, nil) when the
// lease expired or moved to another node so the scheduler can cancel the running job.
func (s *LeaseStore) Renew(ctx context.Context, jobName, nodeID string, ttl time.Duration) (bool, error) {
	name, holder, err := validate(ctx, jobName, nodeID, ttl, true)
	if err != nil {
		return false, err
	}
	now := s.now().UTC()
	filter := bson.D{
		{Key: "_id", Value: name},
		{Key: "node_id", Value: holder},
		{Key: "expires_at", Value: bson.D{{Key: "$gt", Value: now}}},
	}
	update := bson.D{{Key: "$set", Value: bson.D{{Key: "expires_at", Value: now.Add(ttl)}}}}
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
