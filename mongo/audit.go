package mongo

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/abeta-dev/go-app-kit/audit"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

// DefaultAuditCollection is the conventional collection name for audit events.
const DefaultAuditCollection = "audit_logs"

// AuditStore is a MongoDB-backed audit.Store. It is append-only by construction (it
// exposes no update or delete path); grant the application role insert/find only to
// make that guarantee server-enforced.
//
// Events are persisted as their canonical JSON envelope (the same representation the
// PostgreSQL JSONB adapter round-trips) next to queryable scalar columns, so hashes
// recomputed by audit.VerifyChain over listed events match the hashes at write time.
type AuditStore struct {
	c collection
}

var _ audit.Store = (*AuditStore)(nil)

// NewAuditStore builds an AuditStore over coll.
func NewAuditStore(coll *mdb.Collection) (*AuditStore, error) {
	c, err := newDriverCollection(coll)
	if err != nil {
		return nil, err
	}
	return newAuditStore(c), nil
}

func newAuditStore(c collection) *AuditStore { return &AuditStore{c: c} }

// EnsureAuditIndexes creates the per-tenant chain-tail index.
func EnsureAuditIndexes(ctx context.Context, coll *mdb.Collection) error {
	return ensureIndexes(ctx, coll, []indexSpec{
		{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "created_at_us", Value: -1}, {Key: "_id", Value: -1}}},
		{Keys: bson.D{{Key: "entity_type", Value: 1}, {Key: "entity_id", Value: 1}, {Key: "created_at_us", Value: -1}}},
	})
}

type auditDoc struct {
	ID          string `bson:"_id"`
	TenantID    string `bson:"tenant_id"`
	EntityType  string `bson:"entity_type"`
	EntityID    string `bson:"entity_id"`
	Action      string `bson:"action"`
	ActorID     string `bson:"actor_id"`
	CreatedAtUs int64  `bson:"created_at_us"`
	PrevHash    string `bson:"prev_hash"`
	Hash        string `bson:"hash"`
	Event       string `bson:"event"`
}

// Append persists event. The tail hash is resolved exactly like audit.MemoryStore.
func (s *AuditStore) Append(ctx context.Context, event audit.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	prev, hash := audit.ResolveEventHashes(event)
	raw, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("mongo: failed to encode audit event: %w", err)
	}
	doc := auditDoc{
		ID:          event.ID.String(),
		TenantID:    event.TenantID,
		EntityType:  event.EntityType,
		EntityID:    event.EntityID,
		Action:      event.Action,
		ActorID:     event.Actor.ID,
		CreatedAtUs: event.CreatedAt.UTC().UnixMicro(),
		PrevHash:    prev,
		Hash:        hash,
		Event:       string(raw),
	}
	if err := s.c.insertOne(ctx, doc); err != nil {
		return fmt.Errorf("mongo: failed to append audit event: %w", err)
	}
	return nil
}

// LastHash returns the most recently appended hash for tenantID, or "" when none exists.
func (s *AuditStore) LastHash(ctx context.Context, tenantID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var doc auditDoc
	found, err := s.c.findOne(ctx,
		bson.D{{Key: "tenant_id", Value: tenantID}},
		bson.D{{Key: "created_at_us", Value: -1}, {Key: "_id", Value: -1}},
		&doc)
	if err != nil {
		return "", fmt.Errorf("mongo: failed to query tail hash: %w", err)
	}
	if !found {
		return "", nil
	}
	return doc.Hash, nil
}

// ListByTenant returns the tenant's events in chain order (oldest first), ready for
// audit.VerifyChain or audit.VerifyChainV2. A limit <= 0 returns every event.
func (s *AuditStore) ListByTenant(ctx context.Context, tenantID string, limit int64) ([]audit.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var docs []auditDoc
	err := s.c.find(ctx,
		bson.D{{Key: "tenant_id", Value: tenantID}},
		bson.D{{Key: "created_at_us", Value: 1}, {Key: "_id", Value: 1}},
		limit, &docs)
	if err != nil {
		return nil, fmt.Errorf("mongo: failed to list audit events: %w", err)
	}
	events := make([]audit.Event, 0, len(docs))
	for _, d := range docs {
		var e audit.Event
		if err := json.Unmarshal([]byte(d.Event), &e); err != nil {
			return nil, fmt.Errorf("mongo: failed to decode audit event %s: %w", d.ID, err)
		}
		events = append(events, e)
	}
	return events, nil
}
