package mongo

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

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
	// DefaultAuditFilterLimit is the default page size used by ListFiltered when
	// AuditFilter.Limit <= 0.
	DefaultAuditFilterLimit = 50
	// MaxAuditFilterLimit is the upper page size ceiling enforced by ListFiltered.
	MaxAuditFilterLimit = 500
	// MaxAuditQueryLength bounds AuditFilter.Query byte length before regex escaping
	// so oversized search strings cannot trigger excessive pattern compilation or scan cost.
	MaxAuditQueryLength = 128
	// DefaultAuditAppendAttempts is the default retry budget used by AppendWithRetry
	// when maxAttempts <= 0.
	DefaultAuditAppendAttempts = 5
	// MaxAuditAppendAttempts is the upper retry budget cap enforced by AppendWithRetry
	// to prevent unbounded spin loops under sustained contention.
	MaxAuditAppendAttempts = 32

	auditRetryBaseBackoff                = 2 * time.Millisecond
	auditRetryMaxBackoff                 = 50 * time.Millisecond
	maxUUIDv7Millis               uint64 = (1 << 48) - 1
	auditChainIndexName                  = "tenant_id_1_prev_hash_1"
	defaultMaxTrackedOrderTenants        = 4096
)

var (
	// ErrAuditConflictExhausted is returned by AppendWithRetry when all attempts fail due
	// to concurrent (tenant_id, prev_hash) unique-index contention.
	ErrAuditConflictExhausted = errors.New("mongo: audit chain append conflict retries exhausted")
	// ErrNilBuildFunc is returned by AppendWithRetry when buildFn is nil.
	ErrNilBuildFunc = errors.New("mongo: audit event builder function is required")
	// ErrTenantMismatch is returned by AppendWithRetry when the event produced by buildFn
	// has a different TenantID than the target tenantID whose chain tail was loaded.
	ErrTenantMismatch = errors.New("mongo: audit event tenant_id does not match target tenant")
	// ErrInvalidHashedEvent is returned when a pre-hashed audit event (Hash != "") omits
	// ID or CreatedAt, since mutating those fields after hashing would invalidate the digest.
	ErrInvalidHashedEvent = errors.New("mongo: pre-hashed audit event must specify ID and CreatedAt")
	// ErrEmptyTenantID is returned by AuditStore.ListFiltered when AuditFilter.TenantID is blank.
	ErrEmptyTenantID = errors.New("mongo: tenant_id is required")
	// ErrInvalidTimeRange is returned by AuditStore.ListFiltered when both From and To
	// are non-zero and From is strictly after To.
	ErrInvalidTimeRange = errors.New("mongo: audit filter From must not be after To")
	// ErrInvalidAuditQuery is returned by AuditStore.ListFiltered when AuditFilter.Query
	// exceeds MaxAuditQueryLength bytes, contains invalid UTF-8, or contains NUL bytes.
	ErrInvalidAuditQuery = errors.New("mongo: invalid audit search query")
)

// AuditFilter defines tenant-scoped criteria, optional UTC time-range bounds,
// optional case-insensitive literal substring search, and reverse-chronological
// keyset pagination parameters for AuditStore.ListFiltered.
//
// Zero-valued optional fields are omitted from the query:
//   - From and To apply inclusive UTC created_at bounds (From <= created_at <= To);
//     setting both with From strictly after To returns ErrInvalidTimeRange.
//   - Query performs a safe case-insensitive literal substring match (escaped via
//     regexp.QuoteMeta and bounded by MaxAuditQueryLength bytes) across action,
//     actor_id, entity_type, and entity_id.
type AuditFilter struct {
	TenantID      string
	Action        string
	ActorID       string
	EntityType    string
	EntityID      string
	From          time.Time
	To            time.Time
	Query         string
	BeforeOrderID string
	Limit         int
}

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
	c                 appendReader
	newOrderID        func() uuid.UUID
	randInt64N        func(int64) int64
	orderMu           sync.Mutex
	tailOrderIDs      map[string]string
	maxTrackedTenants int
}

var (
	_ audit.Store      = (*AuditStore)(nil)
	_ audit.TailLoader = (*AuditStore)(nil)
)

// NewAuditStore builds an AuditStore over coll.
func NewAuditStore(coll *mdb.Collection) (*AuditStore, error) {
	c, err := newDriverCollection(coll)
	if err != nil {
		return nil, err
	}
	return newAuditStore(c), nil
}

func newAuditStore(c appendReader) *AuditStore {
	return &AuditStore{
		c:                 c,
		newOrderID:        func() uuid.UUID { return uuid.Must(uuid.NewV7()) },
		randInt64N:        rand.Int64N,
		maxTrackedTenants: defaultMaxTrackedOrderTenants,
	}
}

func (s *AuditStore) observeOrderID(tenant, orderID string) {
	if orderID == "" {
		return
	}
	s.orderMu.Lock()
	defer s.orderMu.Unlock()
	if s.tailOrderIDs == nil {
		s.tailOrderIDs = make(map[string]string)
	}
	if cur, ok := s.tailOrderIDs[tenant]; ok {
		if orderID > cur {
			s.tailOrderIDs[tenant] = orderID
		}
		return
	}
	limit := s.maxTrackedTenants
	if limit <= 0 {
		limit = defaultMaxTrackedOrderTenants
	}
	if len(s.tailOrderIDs) >= limit {
		clear(s.tailOrderIDs)
	}
	s.tailOrderIDs[tenant] = orderID
}

func (s *AuditStore) observedOrderID(tenant string) string {
	s.orderMu.Lock()
	defer s.orderMu.Unlock()
	return s.tailOrderIDs[tenant]
}

func clampOrderIDTime(cand uuid.UUID, at time.Time) uuid.UUID {
	if at.IsZero() {
		return cand
	}
	ms := at.UTC().UnixMilli()
	if ms <= 0 {
		return cand
	}
	target := min(uint64(ms), maxUUIDv7Millis)
	var buf [8]byte
	copy(buf[2:8], cand[0:6])
	if binary.BigEndian.Uint64(buf[:]) < target {
		binary.BigEndian.PutUint64(buf[:], target)
		copy(cand[0:6], buf[2:8])
	}
	return cand
}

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

func nextOrderID(cand uuid.UUID, prevOrderID string) string {
	candStr := cand.String()
	if prevOrderID == "" || candStr > prevOrderID {
		return candStr
	}
	if prev, err := uuid.Parse(prevOrderID); err == nil {
		var buf [8]byte
		copy(buf[2:8], prev[0:6])
		ms := binary.BigEndian.Uint64(buf[:])
		if ms < maxUUIDv7Millis {
			binary.BigEndian.PutUint64(buf[:], ms+1)
			copy(cand[0:6], buf[2:8])
			if bumped := cand.String(); bumped > prevOrderID {
				return bumped
			}
		}
	}
	return prevOrderID + "-1"
}

func clampAuditAttempts(maxAttempts int) int {
	if maxAttempts <= 0 {
		return DefaultAuditAppendAttempts
	}
	if maxAttempts > MaxAuditAppendAttempts {
		return MaxAuditAppendAttempts
	}
	return maxAttempts
}

func auditRetryDelay(attempt int, randInt64N func(int64) int64) time.Duration {
	shift := min(attempt, 5)
	capDelay := min(auditRetryBaseBackoff<<shift, auditRetryMaxBackoff)
	return time.Duration(randInt64N(int64(capDelay) + 1))
}

func waitAuditRetry(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Append persists event. For unhashed events, missing IDs default to a monotonic UUIDv7
// and zero CreatedAt defaults to UTC microsecond-precision current time. Pre-hashed events
// (Hash != "") must supply non-nil ID and non-zero CreatedAt (ErrInvalidHashedEvent) so
// stored hashes are never invalidated by post-hash defaults.
func (s *AuditStore) Append(ctx context.Context, event audit.Event) error {
	_, err := s.appendEvent(ctx, event, "")
	return err
}

func (s *AuditStore) appendEvent(ctx context.Context, event audit.Event, prevOrderID string) (audit.Event, error) {
	if err := ctx.Err(); err != nil {
		return audit.Event{}, err
	}
	prev, hash := audit.ResolveEventHashes(event)
	if hash != "" {
		if event.ID == uuid.Nil || event.CreatedAt.IsZero() {
			return audit.Event{}, ErrInvalidHashedEvent
		}
	} else {
		if event.ID == uuid.Nil {
			event.ID = uuid.Must(uuid.NewV7())
		}
		if event.CreatedAt.IsZero() {
			event.CreatedAt = time.Now().UTC()
		}
		event.CreatedAt = event.CreatedAt.UTC().Truncate(time.Microsecond)
	}

	tenant := strings.TrimSpace(event.TenantID)
	if hash == "" {
		event.TenantID = tenant
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return audit.Event{}, fmt.Errorf("mongo: failed to encode audit event: %w", err)
	}
	floorOrderID := max(prevOrderID, s.observedOrderID(tenant))
	doc := auditDoc{
		ID:          event.ID.String(),
		OrderID:     nextOrderID(clampOrderIDTime(s.newOrderID(), event.CreatedAt), floorOrderID),
		TenantID:    tenant,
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
		return audit.Event{}, fmt.Errorf("mongo: failed to append audit event: %w", err)
	}
	s.observeOrderID(tenant, doc.OrderID)
	return event, nil
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.'
}

func containsDupKeyField(s, field string) bool {
	needle := field + ":"
	for offset := 0; ; {
		idx := strings.Index(s[offset:], needle)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		if pos == 0 || !isIdentByte(s[pos-1]) {
			return true
		}
		offset = pos + len(needle)
	}
}

func isAuditChainConflict(err error) bool {
	if !IsDuplicateKey(err) {
		return false
	}
	msg := err.Error()
	if _, afterIdx, ok := strings.Cut(msg, "index: "); ok {
		idxName, _, _ := strings.Cut(afterIdx, " ")
		if idxName == auditChainIndexName {
			return true
		}
		if idxName == "_id_" {
			return false
		}
	}
	if _, after, ok := strings.Cut(msg, "dup key:"); ok {
		return !containsDupKeyField(after, "_id") &&
			containsDupKeyField(after, "tenant_id") &&
			containsDupKeyField(after, "prev_hash")
	}
	return false
}

// AppendWithRetry reloads the tenant's chain tail (prevHash and prevOrderID), calls
// buildFn(prevHash) to construct and hash the next audit.Event, verifies TenantID parity
// fail-closed (ErrTenantMismatch), clamps the new OrderID strictly past prevOrderID (immune
// to cross-replica wall-clock skew), and appends it. When concurrent replicas contend on
// the partial unique (tenant_id, prev_hash) fork-protection index (E11000), AppendWithRetry
// waits a context-aware jittered backoff and retries up to maxAttempts times (defaulting to
// DefaultAuditAppendAttempts when <= 0 and capped at MaxAuditAppendAttempts). Duplicate-key
// errors on other indexes (such as caller _id primary-key collisions) fail immediately
// without burning retries.
func (s *AuditStore) AppendWithRetry(
	ctx context.Context,
	tenantID string,
	maxAttempts int,
	buildFn func(prevHash string) (audit.Event, error),
) (audit.Event, error) {
	if err := ctx.Err(); err != nil {
		return audit.Event{}, err
	}
	if buildFn == nil {
		return audit.Event{}, ErrNilBuildFunc
	}
	attempts := clampAuditAttempts(maxAttempts)
	targetTenant := strings.TrimSpace(tenantID)

	var lastErr error
	for attempt := range attempts {
		doc, _, err := s.lastTailDoc(ctx, targetTenant)
		if err != nil {
			return audit.Event{}, err
		}
		ev, err := buildFn(doc.Hash)
		if err != nil {
			return audit.Event{}, err
		}
		if strings.TrimSpace(ev.TenantID) != targetTenant {
			return audit.Event{}, ErrTenantMismatch
		}
		stored, err := s.appendEvent(ctx, ev, doc.OrderID)
		if err == nil {
			return stored, nil
		}
		if !isAuditChainConflict(err) {
			return audit.Event{}, err
		}
		lastErr = err
		if attempt+1 < attempts {
			if waitErr := waitAuditRetry(ctx, auditRetryDelay(attempt, s.randInt64N)); waitErr != nil {
				return audit.Event{}, waitErr
			}
		}
	}
	return audit.Event{}, fmt.Errorf("%w: %w", ErrAuditConflictExhausted, lastErr)
}

func (s *AuditStore) lastTailDoc(ctx context.Context, tenantID string) (auditDoc, bool, error) {
	if err := ctx.Err(); err != nil {
		return auditDoc{}, false, err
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
		return auditDoc{}, false, fmt.Errorf("mongo: failed to query tail hash: %w", err)
	}
	if !found {
		return auditDoc{}, false, nil
	}
	s.observeOrderID(tenant, doc.OrderID)
	return doc, true, nil
}

// LastTail implements audit.TailLoader, returning the most recently appended non-empty
// audit hash together with its monotonic ordering coordinates (CreatedAt, ID) for
// tenantID, or a zero TailState when no prior hashed events exist.
func (s *AuditStore) LastTail(ctx context.Context, tenantID string) (audit.TailState, error) {
	doc, found, err := s.lastTailDoc(ctx, tenantID)
	if err != nil || !found {
		return audit.TailState{}, err
	}
	var id uuid.UUID
	if doc.ID != "" {
		id, _ = uuid.Parse(doc.ID)
	}
	var createdAt time.Time
	if doc.CreatedAtUs != 0 {
		createdAt = time.UnixMicro(doc.CreatedAtUs).UTC()
	}
	return audit.TailState{
		Hash:      doc.Hash,
		CreatedAt: createdAt,
		ID:        id,
	}, nil
}

// LastHash returns the most recently appended non-empty hash for tenantID, or "" when none exists.
func (s *AuditStore) LastHash(ctx context.Context, tenantID string) (string, error) {
	tail, err := s.LastTail(ctx, tenantID)
	if err != nil {
		return "", err
	}
	return tail.Hash, nil
}

func clampAuditLimit(limit int64) int64 {
	if limit <= 0 || limit > DefaultAuditListLimit {
		return DefaultAuditListLimit
	}
	return limit
}

func clampAuditFilterLimit(limit int) int64 {
	if limit <= 0 {
		return DefaultAuditFilterLimit
	}
	if limit > MaxAuditFilterLimit {
		return MaxAuditFilterLimit
	}
	return int64(limit)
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

func decodeAuditDocs(docs []auditDoc) ([]audit.Event, error) {
	events := make([]audit.Event, 0, len(docs))
	for _, d := range docs {
		e, err := decodeAuditEvent(d.Event)
		if err != nil {
			return nil, fmt.Errorf("mongo: failed to decode audit event %s: %w", d.ID, err)
		}
		events = append(events, e)
	}
	return events, nil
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
	events, err := decodeAuditDocs(docs)
	if err != nil {
		return nil, "", err
	}
	var nextCursor string
	if len(docs) > 0 {
		nextCursor = docs[len(docs)-1].OrderID
	}
	return events, nextCursor, nil
}

func buildAuditTimeBounds(from, to time.Time) (bson.D, error) {
	if !from.IsZero() && !to.IsZero() && from.After(to) {
		return nil, ErrInvalidTimeRange
	}
	var bounds bson.D
	if !from.IsZero() {
		bounds = append(bounds, bson.E{Key: "$gte", Value: from.UTC().UnixMicro()})
	}
	if !to.IsZero() {
		bounds = append(bounds, bson.E{Key: "$lte", Value: to.UTC().UnixMicro()})
	}
	return bounds, nil
}

func buildAuditSearchClause(rawQuery string) (bson.A, error) {
	q := strings.TrimSpace(rawQuery)
	if q == "" {
		return nil, nil
	}
	if len(q) > MaxAuditQueryLength {
		return nil, fmt.Errorf("%w: length exceeds %d bytes", ErrInvalidAuditQuery, MaxAuditQueryLength)
	}
	if !utf8.ValidString(q) {
		return nil, fmt.Errorf("%w: must be valid UTF-8", ErrInvalidAuditQuery)
	}
	if strings.ContainsRune(q, 0) {
		return nil, fmt.Errorf("%w: must not contain null byte", ErrInvalidAuditQuery)
	}
	re := bson.Regex{Pattern: regexp.QuoteMeta(q), Options: "i"}
	return bson.A{
		bson.D{{Key: "action", Value: re}},
		bson.D{{Key: "actor_id", Value: re}},
		bson.D{{Key: "entity_type", Value: re}},
		bson.D{{Key: "entity_id", Value: re}},
	}, nil
}

func buildAuditFilterQuery(tenant string, filter AuditFilter) (bson.D, error) {
	query := bson.D{{Key: "tenant_id", Value: tenant}}
	if action := strings.TrimSpace(filter.Action); action != "" {
		query = append(query, bson.E{Key: "action", Value: action})
	}
	if actorID := strings.TrimSpace(filter.ActorID); actorID != "" {
		query = append(query, bson.E{Key: "actor_id", Value: actorID})
	}
	if entityType := strings.TrimSpace(filter.EntityType); entityType != "" {
		query = append(query, bson.E{Key: "entity_type", Value: entityType})
	}
	if entityID := strings.TrimSpace(filter.EntityID); entityID != "" {
		query = append(query, bson.E{Key: "entity_id", Value: entityID})
	}
	timeBounds, err := buildAuditTimeBounds(filter.From, filter.To)
	if err != nil {
		return nil, err
	}
	if len(timeBounds) > 0 {
		query = append(query, bson.E{Key: "created_at_us", Value: timeBounds})
	}
	searchOr, err := buildAuditSearchClause(filter.Query)
	if err != nil {
		return nil, err
	}
	if len(searchOr) > 0 {
		query = append(query, bson.E{Key: "$or", Value: searchOr})
	}
	if before := strings.TrimSpace(filter.BeforeOrderID); before != "" {
		query = append(query, bson.E{Key: "order_id", Value: bson.D{{Key: "$lt", Value: before}}})
	}
	return query, nil
}

// ListFiltered returns matching audit events for filter.TenantID in reverse-chronological
// order (order_id: -1, newest first) with optional UTC created_at range bounds (From/To),
// optional safe literal case-insensitive substring search (Query), and keyset pagination
// via BeforeOrderID ($lt), along with the nextBeforeOrderID cursor to pass as
// AuditFilter.BeforeOrderID on the next page request (empty when no events are returned).
// TenantID is required (ErrEmptyTenantID); Limit defaults to DefaultAuditFilterLimit (50)
// when <= 0 and is clamped to MaxAuditFilterLimit (500).
func (s *AuditStore) ListFiltered(ctx context.Context, filter AuditFilter) ([]audit.Event, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	tenant := strings.TrimSpace(filter.TenantID)
	if tenant == "" {
		return nil, "", ErrEmptyTenantID
	}
	query, err := buildAuditFilterQuery(tenant, filter)
	if err != nil {
		return nil, "", err
	}
	var docs []auditDoc
	err = s.c.find(ctx,
		query,
		bson.D{{Key: "order_id", Value: -1}},
		clampAuditFilterLimit(filter.Limit), &docs)
	if err != nil {
		return nil, "", fmt.Errorf("mongo: failed to list filtered audit events: %w", err)
	}
	events, err := decodeAuditDocs(docs)
	if err != nil {
		return nil, "", err
	}
	var nextBeforeOrderID string
	if len(docs) > 0 {
		nextBeforeOrderID = docs[len(docs)-1].OrderID
	}
	return events, nextBeforeOrderID, nil
}
