package mongo

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/audit"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	mdb "go.mongodb.org/mongo-driver/v2/mongo"
)

const (
	// DefaultAuditCollection is the conventional collection name for audit events.
	DefaultAuditCollection = "audit_logs"
	// DefaultAuditListLimit bounds ListByTenant and ListByTenantAfter when limit <= 0
	// or exceeds this ceiling, preventing unbounded memory allocation on large tenants.
	DefaultAuditListLimit int64 = 10000
)

// AuditStore is a MongoDB-backed audit.Store. It depends strictly on the narrow
// appendReader seam (insert/find only — no update or delete methods exist on its
// dependency); grant the application role insert/find only to enforce immutability
// at the database layer as well.
//
// Events are assigned a strictly monotonic UUIDv7 order_id at append time so
// same-microsecond events never reverse order even when callers supply random
// UUIDv4 event IDs. A partial unique index on (tenant_id, prev_hash) for hashed
// events rejects concurrent multi-replica chain forks fast instead of silently
// corrupting the ledger.
type AuditStore struct {
	c appendReader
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

func newAuditStore(c appendReader) *AuditStore { return &AuditStore{c: c} }

func auditIndexSpecs() []indexSpec {
	return []indexSpec{
		{Keys: bson.D{{Key: "tenant_id", Value: 1}, {Key: "order_id", Value: -1}}},
		{Keys: bson.D{{Key: "entity_type", Value: 1}, {Key: "entity_id", Value: 1}, {Key: "created_at_us", Value: -1}}},
		{
			Keys:   bson.D{{Key: "tenant_id", Value: 1}, {Key: "prev_hash", Value: 1}},
			Unique: true,
			PartialFilter: bson.D{
				{Key: "hash", Value: bson.D{{Key: "$gt", Value: ""}}},
			},
		},
	}
}

// EnsureAuditIndexes creates the per-tenant monotonic chain-order index, entity lookup
// index, and partial unique (tenant_id, prev_hash) fork-protection index.
func EnsureAuditIndexes(ctx context.Context, coll *mdb.Collection) error {
	return ensureIndexes(ctx, coll, auditIndexSpecs())
}

type auditDoc struct {
	ID          string `bson:"_id"`
	OrderID     string `bson:"order_id"`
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

// Append persists event. Missing IDs default to a monotonic UUIDv7 and zero CreatedAt
// defaults to UTC microsecond-precision current time.
func (s *AuditStore) Append(ctx context.Context, event audit.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if event.ID == uuid.Nil {
		event.ID = uuid.Must(uuid.NewV7())
	}
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	event.CreatedAt = event.CreatedAt.UTC().Truncate(time.Microsecond)

	prev, hash := audit.ResolveEventHashes(event)
	tenant := strings.TrimSpace(event.TenantID)
	if hash == "" {
		event.TenantID = tenant
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("mongo: failed to encode audit event: %w", err)
	}
	doc := auditDoc{
		ID:          event.ID.String(),
		OrderID:     uuid.Must(uuid.NewV7()).String(),
		TenantID:    tenant,
		EntityType:  event.EntityType,
		EntityID:    event.EntityID,
		Action:      event.Action,
		ActorID:     event.Actor.ID,
		CreatedAtUs: event.CreatedAt.UnixMicro(),
		PrevHash:    prev,
		Hash:        hash,
		Event:       string(raw),
	}
	if err := s.c.insertOne(ctx, doc); err != nil {
		return fmt.Errorf("mongo: failed to append audit event: %w", err)
	}
	return nil
}

// LastHash returns the most recently appended non-empty hash for tenantID, or "" when none exists.
func (s *AuditStore) LastHash(ctx context.Context, tenantID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	tenant := strings.TrimSpace(tenantID)
	var doc auditDoc
	found, err := s.c.findOne(ctx,
		bson.D{
			{Key: "tenant_id", Value: tenant},
			{Key: "hash", Value: bson.D{{Key: "$gt", Value: ""}}},
		},
		bson.D{{Key: "order_id", Value: -1}},
		&doc)
	if err != nil {
		return "", fmt.Errorf("mongo: failed to query tail hash: %w", err)
	}
	if !found {
		return "", nil
	}
	return doc.Hash, nil
}

func clampAuditLimit(limit int64) int64 {
	if limit <= 0 || limit > DefaultAuditListLimit {
		return DefaultAuditListLimit
	}
	return limit
}

func decodeAuditEvent(raw string) (audit.Event, error) {
	var e audit.Event
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&e); err != nil {
		return audit.Event{}, err
	}
	return e, nil
}

// ListByTenant returns up to limit (default/cap DefaultAuditListLimit) of the tenant's
// events in monotonic chain order (oldest first), ready for audit.VerifyChain or
// audit.VerifyChainV2. Use ListByTenantAfter for cursor pagination across large chains.
func (s *AuditStore) ListByTenant(ctx context.Context, tenantID string, limit int64) ([]audit.Event, error) {
	events, _, err := s.ListByTenantAfter(ctx, tenantID, "", limit)
	return events, err
}

// ListByTenantAfter returns the next page of up to limit (default/cap DefaultAuditListLimit)
// events for tenantID strictly after afterCursor in monotonic chain order, along with the
// cursor to pass to the next page request (empty when no events are returned).
func (s *AuditStore) ListByTenantAfter(ctx context.Context, tenantID, afterCursor string, limit int64) ([]audit.Event, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	tenant := strings.TrimSpace(tenantID)
	filter := bson.D{{Key: "tenant_id", Value: tenant}}
	if cursor := strings.TrimSpace(afterCursor); cursor != "" {
		filter = append(filter, bson.E{Key: "order_id", Value: bson.D{{Key: "$gt", Value: cursor}}})
	}
	var docs []auditDoc
	err := s.c.find(ctx,
		filter,
		bson.D{{Key: "order_id", Value: 1}},
		clampAuditLimit(limit), &docs)
	if err != nil {
		return nil, "", fmt.Errorf("mongo: failed to list audit events: %w", err)
	}
	events := make([]audit.Event, 0, len(docs))
	for _, d := range docs {
		e, err := decodeAuditEvent(d.Event)
		if err != nil {
			return nil, "", fmt.Errorf("mongo: failed to decode audit event %s: %w", d.ID, err)
		}
		events = append(events, e)
	}
	var nextCursor string
	if len(docs) > 0 {
		nextCursor = docs[len(docs)-1].OrderID
	}
	return events, nextCursor, nil
}
