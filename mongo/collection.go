package mongo

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// ErrNilCollection is returned by constructors when no MongoDB collection is supplied.
var ErrNilCollection = errors.New("mongo: collection is required")

// appendReader is the narrow append-only persistence seam used by AuditStore.
// Omitting update and delete methods guarantees AuditStore cannot mutate or
// delete audit records at compile time.
type appendReader interface {
	insertOne(ctx context.Context, doc any) error
	// findOne decodes the first match into out and reports whether a document was found.
	findOne(ctx context.Context, filter any, sort bson.D, out any) (bool, error)
	// find decodes all matches (bounded by limit when > 0) into out, a pointer to a slice.
	find(ctx context.Context, filter any, sort bson.D, limit int64, out any) error
}

// collection is the persistence seam used by mutable stores in this package.
// It embeds appendReader and is satisfied by driverCollection (backed by
// *mongo.Collection) in production and by scripted fakes in unit tests.
type collection interface {
	appendReader
	// updateOne reports how many documents matched or were upserted.
	updateOne(ctx context.Context, filter, update any, upsert bool) (int64, error)
	// findOneAndUpdate atomically updates the first match and decodes the post-image into out.
	findOneAndUpdate(ctx context.Context, filter, update any, sort bson.D, out any) (bool, error)
	// findOneAndUpsert atomically updates or inserts a matching document and decodes the post-image into out.
	findOneAndUpsert(ctx context.Context, filter, update any, out any) (bool, error)
	// findOneAndDelete atomically deletes the first matching document and decodes it into out.
	findOneAndDelete(ctx context.Context, filter any, out any) (bool, error)
	// deleteOne reports how many documents were removed.
	deleteOne(ctx context.Context, filter any) (int64, error)
	// deleteMany reports how many documents were removed.
	deleteMany(ctx context.Context, filter any) (int64, error)
	// createIndexes creates the given index specifications idempotently.
	createIndexes(ctx context.Context, specs []indexSpec) error
}

// driverCollection adapts *mongo.Collection to the collection seam.
type driverCollection struct {
	c *mdb.Collection
}

func newDriverCollection(c *mdb.Collection) (collection, error) {
	if c == nil {
		return nil, ErrNilCollection
	}
	return driverCollection{c: c}, nil
}

func (d driverCollection) insertOne(ctx context.Context, doc any) error {
	_, err := d.c.InsertOne(ctx, doc)
	return err
}

func (d driverCollection) updateOne(ctx context.Context, filter, update any, upsert bool) (int64, error) {
	res, err := d.c.UpdateOne(ctx, filter, update, options.UpdateOne().SetUpsert(upsert))
	if err != nil {
		return 0, err
	}
	return res.MatchedCount + res.UpsertedCount, nil
}

func (d driverCollection) findOne(ctx context.Context, filter any, sort bson.D, out any) (bool, error) {
	opts := options.FindOne()
	if len(sort) > 0 {
		opts.SetSort(sort)
	}
	err := d.c.FindOne(ctx, filter, opts).Decode(out)
	return foundOrErr(err)
}

func (d driverCollection) findOneAndUpdate(ctx context.Context, filter, update any, sort bson.D, out any) (bool, error) {
	opts := options.FindOneAndUpdate().SetReturnDocument(options.After)
	if len(sort) > 0 {
		opts.SetSort(sort)
	}
	err := d.c.FindOneAndUpdate(ctx, filter, update, opts).Decode(out)
	return foundOrErr(err)
}

func (d driverCollection) findOneAndUpsert(ctx context.Context, filter, update any, out any) (bool, error) {
	opts := options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)
	err := d.c.FindOneAndUpdate(ctx, filter, update, opts).Decode(out)
	return foundOrErr(err)
}

func (d driverCollection) findOneAndDelete(ctx context.Context, filter any, out any) (bool, error) {
	err := d.c.FindOneAndDelete(ctx, filter).Decode(out)
	return foundOrErr(err)
}

func (d driverCollection) createIndexes(ctx context.Context, specs []indexSpec) error {
	return ensureIndexes(ctx, d.c, specs)
}

func (d driverCollection) deleteOne(ctx context.Context, filter any) (int64, error) {
	res, err := d.c.DeleteOne(ctx, filter)
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (d driverCollection) deleteMany(ctx context.Context, filter any) (int64, error) {
	res, err := d.c.DeleteMany(ctx, filter)
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

func (d driverCollection) find(ctx context.Context, filter any, sort bson.D, limit int64, out any) error {
	opts := options.Find()
	if len(sort) > 0 {
		opts.SetSort(sort)
	}
	if limit > 0 {
		opts.SetLimit(limit)
	}
	cur, err := d.c.Find(ctx, filter, opts)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), disconnectCleanupTimeout)
		defer cancel()
		_ = cur.Close(closeCtx)
	}()
	return cur.All(ctx, out)
}

func foundOrErr(err error) (bool, error) {
	if err == nil {
		return true, nil
	}
	if IsNotFound(err) {
		return false, nil
	}
	return false, err
}

// IsNotFound reports whether err is or wraps mongo.ErrNoDocuments.
func IsNotFound(err error) bool {
	return errors.Is(err, mdb.ErrNoDocuments)
}

// IsDuplicateKey reports whether err is a MongoDB E11000 duplicate-key violation.
func IsDuplicateKey(err error) bool {
	return err != nil && mdb.IsDuplicateKeyError(err)
}

// ceilMillis rounds a positive duration up to whole milliseconds so BSON Date
// millisecond truncation never yields expires_at <= now.
func ceilMillis(d time.Duration) int64 {
	ms := d.Milliseconds()
	if d%time.Millisecond != 0 {
		ms++
	}
	return ms
}

// addTTL adds a positive TTL rounded up to whole milliseconds to a UTC BSON Date boundary
// without overflowing time.Duration for durations near math.MaxInt64.
func addTTL(t time.Time, d time.Duration) time.Time {
	base := t.UTC().Truncate(time.Millisecond)
	ms := ceilMillis(d)
	const maxDurMillis = math.MaxInt64 / int64(time.Millisecond)
	if ms > maxDurMillis {
		return base.Add(time.Duration(maxDurMillis) * time.Millisecond).Add(time.Duration(ms-maxDurMillis) * time.Millisecond)
	}
	return base.Add(time.Duration(ms) * time.Millisecond)
}

const defaultUpsertRetryAttempts = 3

// checkStoreReady verifies that a store has a backing collection and that ctx is still live.
func checkStoreReady(ctx context.Context, hasColl bool) error {
	if !hasColl {
		return ErrNilCollection
	}
	return ctx.Err()
}

// retryDuplicateKey retries fn up to maxAttempts times on MongoDB SERVER-14322 E11000 races,
// aborting immediately if ctx is canceled between attempts.
func retryDuplicateKey(ctx context.Context, maxAttempts int, fn func() error) error {
	var err error
	for attempt := range maxAttempts {
		if attempt > 0 {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
		}
		err = fn()
		if err == nil || !IsDuplicateKey(err) {
			return err
		}
	}
	return err
}

// serverDateAddExpr returns a MongoDB 5.0+ aggregation expression for $$NOW + ceilMillis(d).
func serverDateAddExpr(d time.Duration) bson.D {
	return bson.D{{
		Key: "$dateAdd",
		Value: bson.D{
			{Key: "startDate", Value: "$$NOW"},
			{Key: "unit", Value: "millisecond"},
			{Key: "amount", Value: ceilMillis(d)},
		},
	}}
}

// serverExprCmp builds an $expr comparing $<field> against MongoDB server $$NOW.
// Callers must pair it with {field: {$type: "date"}} so missing/null fields never match.
func serverExprCmp(op, field string) bson.E {
	return bson.E{
		Key:   "$expr",
		Value: bson.D{{Key: op, Value: bson.A{"$" + field, "$$NOW"}}},
	}
}

// bsonLiteral wraps caller-controlled values inside aggregation-pipeline $set stages
// so strings beginning with "$" are never evaluated as field paths.
func bsonLiteral(v any) bson.D {
	return bson.D{{Key: "$literal", Value: v}}
}

// indexSpec describes one index a store requires. EnsureIndexes creates them idempotently.
type indexSpec struct {
	Keys   bson.D
	Unique bool
	// TTLSeconds, when non-nil, makes this a TTL index (expireAfterSeconds).
	TTLSeconds *int32
	// PartialFilter optionally restricts the index to matching documents.
	PartialFilter bson.D
}

func (s indexSpec) model() mdb.IndexModel {
	opts := options.Index()
	if s.Unique {
		opts.SetUnique(true)
	}
	if s.TTLSeconds != nil {
		opts.SetExpireAfterSeconds(*s.TTLSeconds)
	}
	if len(s.PartialFilter) > 0 {
		opts.SetPartialFilterExpression(s.PartialFilter)
	}
	return mdb.IndexModel{Keys: s.Keys, Options: opts}
}

func ensureIndexes(ctx context.Context, c *mdb.Collection, specs []indexSpec) error {
	if c == nil {
		return ErrNilCollection
	}
	models := make([]mdb.IndexModel, len(specs))
	for i, s := range specs {
		models[i] = s.model()
	}
	if _, err := c.Indexes().CreateMany(ctx, models); err != nil {
		return fmt.Errorf("mongo: create indexes on %s: %w", c.Name(), err)
	}
	return nil
}
