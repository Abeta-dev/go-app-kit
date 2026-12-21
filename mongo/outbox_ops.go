package mongo

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
	"unicode"

	"github.com/abeta-dev/go-app-kit/outbox"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
)

const (
	// DefaultMaxCoalescedItems is the default retained array ceiling for EnqueueCoalesceAppend.
	DefaultMaxCoalescedItems = 100

	maxCoalescedItems    = 1000
	maxCancelFilterDepth = 16
	defaultCoalesceField = "coalesced_items"
)

var (
	// ErrEmptyFilter is returned by CancelPendingByFilter when no effective filter predicate is supplied.
	ErrEmptyFilter = errors.New("mongo: cancel filter must not be empty")
	// ErrUnsafeFilter is returned by CancelPendingByFilter when the caller filter contains disallowed
	// operators ($where, $function, $accumulator, $expr, $jsonSchema), opaque raw BSON, empty/whitespace
	// keys, excessive nesting, or degenerate empty logical clauses.
	ErrUnsafeFilter = errors.New("mongo: cancel filter contains disallowed or invalid predicate")
	// ErrEmptyDedupeKey is returned by EnqueueCoalesceAppend when event.DedupeKey is empty.
	ErrEmptyDedupeKey = errors.New("mongo: dedupe key is required for coalesce append")
	// ErrInvalidCoalesceField is returned by EnqueueCoalesceAppend when Field is unsafe or reserved.
	ErrInvalidCoalesceField = errors.New("mongo: invalid or reserved coalesce array field name")
	// ErrInvalidCoalesceMaxItems is returned by EnqueueCoalesceAppend when MaxItems is negative.
	ErrInvalidCoalesceMaxItems = errors.New("mongo: coalesce max items must not be negative")
)

var forbiddenCancelOperators = map[string]struct{}{
	"$where":       {},
	"$function":    {},
	"$accumulator": {},
	"$expr":        {},
	"$jsonschema":  {},
}

var reservedOutboxFields = map[string]struct{}{
	"_id":            {},
	"aggregate_type": {},
	"aggregate_id":   {},
	"event_type":     {},
	"dedupe_key":     {},
	"payload":        {},
	"status":         {},
	"retry_count":    {},
	"max_retries":    {},
	"last_error":     {},
	"scheduled_at":   {},
	"next_retry_at":  {},
	"locked_until":   {},
	"lease_token":    {},
	"published_at":   {},
	"created_at":     {},
}

// CoalesceAppendOptions configures atomic bounded array-append coalescing via
// MongoDB $push + $each + $slice on OutboxStore.EnqueueCoalesceAppend.
type CoalesceAppendOptions struct {
	// Field is the top-level BSON array field appended atomically (default: "coalesced_items").
	// Must not contain "$", ".", whitespace, or control characters, and must not collide with
	// reserved outbox document fields.
	Field string
	// Value is the element appended to Field on every coalesced enqueue. Defaults to event.Payload when nil.
	Value any
	// MaxItems bounds the retained array via $slice: -MaxItems (keeping the most recent entries).
	// Zero defaults to DefaultMaxCoalescedItems (100); values above 1000 are capped; negative values error.
	MaxItems int
	// KeepInitialSchedule, when true, places scheduled_at and next_retry_at in $setOnInsert
	// instead of $set so sustained event bursts cannot starve delivery indefinitely.
	KeepInitialSchedule bool
}

func validateCoalesceField(raw string) (string, error) {
	field := strings.TrimSpace(raw)
	if field == "" {
		return defaultCoalesceField, nil
	}
	if strings.ContainsFunc(field, func(r rune) bool {
		return r == '$' || r == '.' || unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return "", ErrInvalidCoalesceField
	}
	if _, reserved := reservedOutboxFields[field]; reserved {
		return "", ErrInvalidCoalesceField
	}
	return field, nil
}

// EnqueueCoalesceAppend upserts a PENDING event keyed by event.DedupeKey and atomically
// appends opts.Value (or event.Payload when nil) into the bounded BSON array field opts.Field
// using $push + $each + $slice: -MaxItems so burst coalescers never clobber prior items.
//
// Because FetchPendingBatch and outbox.Relay decode only standard outbox.Event fields
// (carrying the latest Event.Payload), call GetCoalescedItems(ctx, event.ID, opts.Field, &items)
// inside your publisher to retrieve the accumulated array entries.
func (s *OutboxStore) EnqueueCoalesceAppend(ctx context.Context, event outbox.Event, opts CoalesceAppendOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dedupeKey := strings.TrimSpace(event.DedupeKey)
	if dedupeKey == "" {
		return ErrEmptyDedupeKey
	}
	field, err := validateCoalesceField(opts.Field)
	if err != nil {
		return err
	}
	if opts.MaxItems < 0 {
		return ErrInvalidCoalesceMaxItems
	}
	maxItems := opts.MaxItems
	if maxItems == 0 {
		maxItems = DefaultMaxCoalescedItems
	} else if maxItems > maxCoalescedItems {
		maxItems = maxCoalescedItems
	}

	event.DedupeKey = dedupeKey
	event.Status = outbox.StatusPending
	event = outbox.NormalizeEvent(event, s.currentTime())

	val := opts.Value
	if val == nil {
		val = event.Payload
	}

	setDoc := bson.D{
		{Key: "aggregate_type", Value: event.AggregateType},
		{Key: "aggregate_id", Value: event.AggregateID},
		{Key: "event_type", Value: event.EventType},
		{Key: "payload", Value: event.Payload},
		{Key: "retry_count", Value: 0},
		{Key: "last_error", Value: ""},
		{Key: "max_retries", Value: event.MaxRetries},
	}
	setOnInsert := bson.D{
		{Key: "_id", Value: event.ID.String()},
		{Key: "created_at", Value: event.CreatedAt.UTC()},
	}
	if opts.KeepInitialSchedule {
		setOnInsert = append(setOnInsert,
			bson.E{Key: "scheduled_at", Value: event.ScheduledAt.UTC()},
			bson.E{Key: "next_retry_at", Value: event.NextRetryAt.UTC()},
		)
	} else {
		setDoc = append(setDoc,
			bson.E{Key: "scheduled_at", Value: event.ScheduledAt.UTC()},
			bson.E{Key: "next_retry_at", Value: event.NextRetryAt.UTC()},
		)
	}

	update := bson.D{
		{Key: "$set", Value: setDoc},
		{Key: "$setOnInsert", Value: setOnInsert},
		{Key: "$push", Value: bson.D{
			{Key: field, Value: bson.D{
				{Key: "$each", Value: bson.A{val}},
				{Key: "$slice", Value: -maxItems},
			}},
		}},
	}
	return s.upsertCoalesce(ctx, dedupeKey, update)
}

// GetCoalescedItems loads the bounded BSON array written by EnqueueCoalesceAppend under
// field (defaulting to "coalesced_items" when blank) on the outbox event identified by id
// and unmarshals it into dst (a pointer to a slice, such as *[]MyItem or *[][]byte).
//
// Returns (false, nil) when the event document does not exist or does not contain a non-null
// value at field, and (true, nil) when the array was decoded into dst.
func (s *OutboxStore) GetCoalescedItems(ctx context.Context, id uuid.UUID, field string, dst any) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	cleanField, err := validateCoalesceField(field)
	if err != nil {
		return false, err
	}
	var raw bson.Raw
	found, err := s.c.findOne(ctx, bson.D{{Key: "_id", Value: id.String()}}, nil, &raw)
	if err != nil {
		return false, fmt.Errorf("mongo: failed to load coalesced outbox items: %w", err)
	}
	if !found {
		return false, nil
	}
	rv := raw.Lookup(cleanField)
	if rv.IsZero() || rv.Type == bson.TypeNull {
		return false, nil
	}
	if err := rv.Unmarshal(dst); err != nil {
		return false, fmt.Errorf("mongo: failed to decode coalesced outbox items: %w", err)
	}
	return true, nil
}

// CancelPendingByDedupeKey removes PENDING events matching dedupeKey (for cancellation or erasure).
// Blank keys are a safe no-op returning (0, nil). PROCESSING and terminal events are never deleted.
func (s *OutboxStore) CancelPendingByDedupeKey(ctx context.Context, dedupeKey string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	key := strings.TrimSpace(dedupeKey)
	if key == "" {
		return 0, nil
	}
	return s.cancelPending(ctx, bson.D{{Key: "dedupe_key", Value: key}})
}

// CancelPendingBySubject removes PENDING events matching aggregateType and aggregateID
// (for example, cancelling pending notifications during DPDP subject erasure).
// Blank aggregateType or aggregateID returns (0, nil) safely without deleting any records.
func (s *OutboxStore) CancelPendingBySubject(ctx context.Context, aggregateType, aggregateID string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	aggType := strings.TrimSpace(aggregateType)
	aggID := strings.TrimSpace(aggregateID)
	if aggType == "" || aggID == "" {
		return 0, nil
	}
	return s.cancelPending(ctx, bson.D{
		{Key: "aggregate_type", Value: aggType},
		{Key: "aggregate_id", Value: aggID},
	})
}

func mapToCancelDoc(m map[string]any) bson.D {
	out := make(bson.D, 0, len(m))
	for k, val := range m {
		out = append(out, bson.E{Key: k, Value: val})
	}
	return out
}

func isOpaqueBSON(v any) bool {
	switch v.(type) {
	case bson.Raw, *bson.Raw, bson.RawValue, *bson.RawValue:
		return true
	default:
		return false
	}
}

func asCancelDoc(v any) (bson.D, bool) {
	if v == nil {
		return nil, false
	}
	switch d := v.(type) {
	case bson.D:
		return d, true
	case bson.M:
		return mapToCancelDoc(d), true
	case map[string]any:
		return mapToCancelDoc(d), true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil, false
		}
		return asCancelDoc(rv.Elem().Interface())
	}
	if rv.Kind() == reflect.Map && rv.Type().Key().Kind() == reflect.String {
		out := make(bson.D, 0, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			out = append(out, bson.E{Key: iter.Key().String(), Value: iter.Value().Interface()})
		}
		return out, true
	}
	return nil, false
}

func asCancelSlice(v any) ([]any, bool) {
	if v == nil {
		return nil, false
	}
	switch s := v.(type) {
	case bson.A:
		return s, true
	case []any:
		return s, true
	case []byte:
		return nil, false
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil, false
		}
		return asCancelSlice(rv.Elem().Interface())
	}
	if (rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array) && rv.Type().Elem().Kind() != reflect.Uint8 {
		out := make([]any, rv.Len())
		for i := range rv.Len() {
			out[i] = rv.Index(i).Interface()
		}
		return out, true
	}
	return nil, false
}

func validateLogicalClauses(v any, depth int) error {
	items, ok := asCancelSlice(v)
	if !ok || len(items) == 0 {
		return ErrUnsafeFilter
	}
	for _, item := range items {
		sub, ok := asCancelDoc(item)
		if !ok {
			return ErrUnsafeFilter
		}
		if err := validateCancelDoc(sub, depth); err != nil {
			return ErrUnsafeFilter
		}
	}
	return nil
}

func validateCancelElem(elem bson.E, depth int) error {
	key := strings.TrimSpace(elem.Key)
	if key == "" {
		return ErrUnsafeFilter
	}
	lk := strings.ToLower(key)
	if _, blocked := forbiddenCancelOperators[lk]; blocked {
		return ErrUnsafeFilter
	}
	if lk == "$and" || lk == "$or" || lk == "$nor" {
		return validateLogicalClauses(elem.Value, depth+1)
	}
	return validateCancelValue(elem.Value, depth+1)
}

func validateCancelValue(v any, depth int) error {
	if depth > maxCancelFilterDepth || isOpaqueBSON(v) {
		return ErrUnsafeFilter
	}
	if sub, ok := asCancelDoc(v); ok {
		for _, elem := range sub {
			if err := validateCancelElem(elem, depth); err != nil {
				return err
			}
		}
		return nil
	}
	if items, ok := asCancelSlice(v); ok {
		for _, item := range items {
			if err := validateCancelValue(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCancelDoc(doc bson.D, depth int) error {
	if depth > maxCancelFilterDepth {
		return ErrUnsafeFilter
	}
	if len(doc) == 0 {
		return ErrEmptyFilter
	}
	effective := 0
	for _, elem := range doc {
		if strings.EqualFold(strings.TrimSpace(elem.Key), "$comment") {
			continue
		}
		effective++
		if err := validateCancelElem(elem, depth); err != nil {
			return err
		}
	}
	if effective == 0 {
		return ErrEmptyFilter
	}
	return nil
}

// CancelPendingByFilter removes PENDING events matching filter. The query is unconditionally
// intersected with status == PENDING via $and so caller predicates can never affect leased
// or terminal records. Empty or $comment-only filters are rejected with ErrEmptyFilter;
// filters containing $where, $function, $accumulator, $expr, $jsonSchema, opaque raw BSON,
// empty/whitespace keys, excessive nesting, or empty logical clauses ($and/$or/$nor) are
// rejected with ErrUnsafeFilter.
func (s *OutboxStore) CancelPendingByFilter(ctx context.Context, filter bson.D) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := validateCancelDoc(filter, 0); err != nil {
		return 0, err
	}
	return s.cancelPending(ctx, filter)
}

func (s *OutboxStore) cancelPending(ctx context.Context, predicate bson.D) (int64, error) {
	scoped := bson.D{{Key: "$and", Value: bson.A{
		bson.D{{Key: "status", Value: string(outbox.StatusPending)}},
		predicate,
	}}}
	deleted, err := s.c.deleteMany(ctx, scoped)
	if err != nil {
		return 0, fmt.Errorf("mongo: failed to cancel pending outbox events: %w", err)
	}
	return deleted, nil
}

// OldestDuePendingAt returns the earliest NextRetryAt timestamp among all PENDING events due
// at or before now, for SLO lag alerting. When now is zero, the configured store clock is used
// (falling back to time.Now().UTC()) so the query stays strictly index-range-bounded on the
// {status: 1, next_retry_at: 1} partial index without scanning future-scheduled pending events
// or executing an in-memory sort. Returns (time.Time{}, false, nil) when no due PENDING events exist.
func (s *OutboxStore) OldestDuePendingAt(ctx context.Context, now time.Time) (time.Time, bool, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, false, err
	}
	cutoff := now.UTC()
	if now.IsZero() {
		cutoff = s.currentTime()
	}
	filter := bson.D{
		{Key: "status", Value: string(outbox.StatusPending)},
		{Key: "next_retry_at", Value: bson.D{{Key: "$lte", Value: cutoff}}},
	}

	var doc outboxDoc
	found, err := s.c.findOne(ctx, filter, bson.D{{Key: "next_retry_at", Value: 1}}, &doc)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("mongo: failed to query oldest due outbox event: %w", err)
	}
	if !found {
		return time.Time{}, false, nil
	}
	return doc.NextRetryAt.UTC(), true, nil
}
