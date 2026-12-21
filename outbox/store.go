package outbox

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/google/uuid"
)

var tableNameRegex = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$`)

// ErrInvalidTableName is returned when a table name does not match a valid SQL identifier.
var ErrInvalidTableName = errors.New("outbox: invalid table name")

// ErrLeaseExpired is returned when updating an outbox event whose lease has expired
// or been acquired by another worker.
var ErrLeaseExpired = errors.New("outbox: lease expired or acquired by another worker")

// ValidateTableName validates a SQL table name (optionally schema-qualified)
// against a strict identifier regex to prevent SQL injection.
func ValidateTableName(name string) error {
	if !tableNameRegex.MatchString(name) {
		return fmt.Errorf("%w: %q does not match identifier pattern '^[a-zA-Z_][a-zA-Z0-9_]*(\\.[a-zA-Z_][a-zA-Z0-9_]*)?$'", ErrInvalidTableName, name)
	}
	return nil
}

// RelayStore is the driver-agnostic persistence adapter consumed by Relay.
// Backends (PostgreSQL via outbox/pgstore, MongoDB, SQLite, MemoryStore, etc.)
// implement RelayStore without coupling callers to a specific SQL driver.
type RelayStore interface {
	FetchPendingBatch(ctx context.Context, limit int) ([]Event, error)
	MarkPublished(ctx context.Context, id uuid.UUID, leaseToken ...uuid.UUID) error
	MarkFailed(ctx context.Context, id uuid.UUID, lastErr string, nextRetry time.Time, finalFail bool, leaseToken ...uuid.UUID) error
}

// Enqueuer is the driver-agnostic interface for writing outbox events outside
// a database-driver-specific transaction handle.
type Enqueuer interface {
	Enqueue(ctx context.Context, event Event) error
}

// Rescheduler is an optional capability interface implemented by outbox stores
// that support deferring an event to nextAttemptAt without incrementing retry_count.
type Rescheduler interface {
	Reschedule(ctx context.Context, id uuid.UUID, nextAttemptAt time.Time, reason string, leaseToken ...uuid.UUID) error
}

// LeaseDurationProvider is an optional capability interface implemented by outbox
// stores (such as MemoryStore, outbox/pgstore.Store, and mongo.OutboxStore) that
// report the lease duration granted by FetchPendingBatch. When implemented, NewRelay
// validates that the store's configured lease duration is >= 5s and strictly exceeds
// RelayConfig.PublishTimeout.
type LeaseDurationProvider interface {
	LeaseDuration() time.Duration
}
