package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"time"

	"github.com/abeta-dev/go-libs/workerpool"
	"github.com/google/uuid"
)

var (
	// ErrMissingDB is returned by database-backed audit adapters (such as audit/pgstore) when db is nil.
	ErrMissingDB = errors.New("database operator is required for audit recording")
	// ErrInvalidTableName is returned when a table name does not match a strict SQL identifier.
	ErrInvalidTableName = errors.New("invalid table name")
)

var tableNameRegex = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$`)

// ValidateTableName validates a SQL table name (optionally schema-qualified)
// against a strict identifier regex to prevent SQL injection.
func ValidateTableName(name string) error {
	if !tableNameRegex.MatchString(name) {
		return fmt.Errorf("%w: %q does not match identifier pattern '^[a-zA-Z_][a-zA-Z0-9_]*(\\.[a-zA-Z_][a-zA-Z0-9_]*)?$'", ErrInvalidTableName, name)
	}
	return nil
}

type contextKey struct{}
type commentContextKey struct{}

// Actor captures the identity and network provenance of the person or system performing an action.
type Actor struct {
	ID        string `json:"id"`
	Email     string `json:"email,omitempty"`
	Role      string `json:"role,omitempty"`
	IPAddress string `json:"ip_address,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// ContextWithActor attaches actor details to the request context.
func ContextWithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, contextKey{}, actor)
}

// ActorFromContext extracts actor details from the context if available.
func ActorFromContext(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(contextKey{}).(Actor)
	return actor, ok
}

// WithComment attaches an operational justification comment to the request context.
// Audit log recorders automatically extract this comment to populate audit_logs.comment.
func WithComment(ctx context.Context, comment string) context.Context {
	return context.WithValue(ctx, commentContextKey{}, comment)
}

// Comment extracts the operational justification comment from ctx, or returns empty string if not set.
func Comment(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, ok := ctx.Value(commentContextKey{}).(string)
	if !ok {
		return ""
	}
	return v
}

// FieldDiff represents a single property change between before and after states.
type FieldDiff struct {
	Old any `json:"old"`
	New any `json:"new"`
}

// Event models a compliance audit record (append-only for application roles; database owner/superuser can bypass).
type Event struct {
	ID          uuid.UUID            `json:"id"`
	TenantID    string               `json:"tenant_id,omitempty"`
	Actor       Actor                `json:"actor"`
	Action      string               `json:"action"`
	EntityType  string               `json:"entity_type"`
	EntityID    string               `json:"entity_id"`
	BeforeState map[string]any       `json:"before_state,omitempty"`
	AfterState  map[string]any       `json:"after_state,omitempty"`
	Diff        map[string]FieldDiff `json:"diff,omitempty"`
	Comment     string               `json:"comment,omitempty"`
	Metadata    map[string]string    `json:"metadata,omitempty"`
	PrevHash    string               `json:"prev_hash,omitempty"`
	Hash        string               `json:"hash,omitempty"`
	CreatedAt   time.Time            `json:"created_at"`
}

// ComputeHash calculates a deterministic SHA-256 tamper-evident hash chaining prevHash with the event fields (legacy v1 format).
func ComputeHash(prevHash string, event Event) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s|%s|%d",
		prevHash,
		event.ID.String(),
		event.Actor.ID,
		event.Action,
		event.EntityType,
		event.EntityID,
		event.Comment,
		event.CreatedAt.UTC().UnixNano(),
	)
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeDiff calculates structural property differences between before and after states.
func ComputeDiff(before, after map[string]any) map[string]FieldDiff {
	diff := make(map[string]FieldDiff)

	// Check modified and removed fields
	for k, oldVal := range before {
		newVal, exists := after[k]
		if !exists {
			diff[k] = FieldDiff{Old: oldVal, New: nil}
			continue
		}
		if !reflect.DeepEqual(oldVal, newVal) {
			diff[k] = FieldDiff{Old: oldVal, New: newVal}
		}
	}

	// Check newly added fields
	for k, newVal := range after {
		if _, exists := before[k]; !exists {
			diff[k] = FieldDiff{Old: nil, New: newVal}
		}
	}

	return diff
}

// NewEvent initializes an Event with a monotonic UUIDv7 identifier, automatically
// resolving non-empty diffs, context comments, and UTC microsecond timestamps.
func NewEvent(ctx context.Context, action, entityType, entityID string, before, after map[string]any) Event {
	actor, _ := ActorFromContext(ctx)
	comment := Comment(ctx)

	var diff map[string]FieldDiff
	if before != nil || after != nil {
		if computed := ComputeDiff(before, after); len(computed) > 0 {
			diff = computed
		}
	}

	return Event{
		ID:          uuid.Must(uuid.NewV7()),
		Actor:       actor,
		Action:      action,
		EntityType:  entityType,
		EntityID:    entityID,
		BeforeState: before,
		AfterState:  after,
		Diff:        diff,
		Comment:     comment,
		Metadata:    make(map[string]string),
		CreatedAt:   time.Now().UTC().Truncate(time.Microsecond),
	}
}

// Recorder defines methods to record audit trails synchronously or asynchronously.
type Recorder interface {
	Record(ctx context.Context, event Event) error
	RecordAsync(event Event) error
	Close()
}

// QueueFullPolicy defines the behavior when the asynchronous audit logging queue is full.
type QueueFullPolicy string

const (
	// PolicyFallbackSync synchronously persists the audit log to the database if the queue is full.
	// This guarantees zero loss of audit trails under load spikes (recommended for SOC2/ISO27001).
	PolicyFallbackSync QueueFullPolicy = "FALLBACK_SYNC"

	// PolicyBlock blocks the caller until queue capacity is available or timeout occurs.
	PolicyBlock QueueFullPolicy = "BLOCK"

	// PolicyDrop drops the event and logs a warning when the queue is full.
	PolicyDrop QueueFullPolicy = "DROP"
)

// DefaultSyncFallbackTimeout defines the maximum duration allowed when falling back to synchronous database persist.
const DefaultSyncFallbackTimeout = 3 * time.Second

func submitAuditAsync(
	pool *workerpool.Pool,
	logger *slog.Logger,
	policy QueueFullPolicy,
	fallbackTimeout time.Duration,
	event Event,
	recordFn func(context.Context, Event) error,
) error {
	event = cloneEvent(event)
	task := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := recordFn(ctx, event); err != nil {
			logger.Error("failed to record async audit log",
				"id", event.ID,
				"action", event.Action,
				"entity_type", event.EntityType,
				"error", err,
			)
		}
	}

	err := pool.Submit(task)
	if err == nil {
		return nil
	}

	if errors.Is(err, workerpool.ErrQueueFull) {
		switch policy {
		case PolicyFallbackSync:
			logger.Warn("audit async queue full; falling back to synchronous database persist",
				"id", event.ID,
				"action", event.Action,
				"entity_type", event.EntityType,
			)
			ctx, cancel := context.WithTimeout(context.Background(), fallbackTimeout)
			defer cancel()
			return recordFn(ctx, event)
		case PolicyBlock:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return pool.SubmitContext(ctx, task)
		case PolicyDrop:
			logger.Warn("audit async queue full; dropping audit log event",
				"id", event.ID,
				"action", event.Action,
				"entity_type", event.EntityType,
			)
			return err
		}
	}

	return err
}
