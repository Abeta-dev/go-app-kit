# `mongo`

> Optional adapter submodule (own `go.mod`): `github.com/abeta-dev/go-app-kit/mongo`, built on `go.mongodb.org/mongo-driver/v2`. The root `go-app-kit` module never imports or requires the MongoDB driver.

MongoDB implementations of the go-app-kit persistence ports so a multi-replica service can back scheduler leases, outbox relays, audit chains, idempotency keys, and feature flags in MongoDB instead of process-local in-memory stores.

| Port | Adapter | Notes |
| :--- | :--- | :--- |
| `scheduler.LeaseStore` + `scheduler.LeaseRenewer` | `LeaseStore` | One document per job, acquired atomically with sub-ms TTL rounding; uses MongoDB server `$$NOW` / `$dateAdd` in `Renew` and zero-`now` `TryAcquire` when no custom test clock is injected. |
| `outbox.RelayStore` + `outbox.Enqueuer` + `outbox.Rescheduler` | `OutboxStore` | ESR-compliant partial polling indexes (`PENDING`, oldest-due `{status: 1, next_retry_at: 1}`, and expired `PROCESSING`), atomic `findOneAndUpdate` leasing with server `$$NOW` and bounded `limit`, partial-batch preservation on mid-loop errors, UUID lease-token + terminal-status fencing, context-aware bounded `DedupeKey` coalescing retries, atomic `$push`/`$slice` burst coalescing (`EnqueueCoalesceAppend`, `CoalesceAppendOptions`) with companion array reader (`GetCoalescedItems`), pending cancellation (`CancelPendingByDedupeKey`, `CancelPendingBySubject`, `CancelPendingByFilter` marshaling once to `bson.Raw` and validating every serialized element, array item, `$comment` value, and BSON type against `$where`/`$function`/`$accumulator`/`$expr`/`$jsonSchema`/`$regex` and BSON regex/JavaScript values), partial-indexed backlog lag probing (`OldestDuePendingAt`), and livelock protection. |
| `audit.Store` + `audit.TailLoader` | `AuditStore` | Append-only by construction (depends strictly on narrow `appendReader` seam); implements `audit.TailLoader` (`LastTail` returning `(Hash, CreatedAt, ID)` for recorder clock-skew clamping), assigns monotonic UUIDv7 `order_id` for same-microsecond ordering, refuses mutating `ID`/`CreatedAt` on pre-hashed events (`ErrInvalidHashedEvent`), partial unique `(tenant_id, prev_hash)` fork protection, `AppendWithRetry` conflict-retry loop scoped strictly to `(tenant_id, prev_hash)` `E11000` conflicts (failing fast on `_id` collisions) with clock-skew-safe monotonic `order_id` clamping, fail-closed `ErrTenantMismatch`, `MaxAuditAppendAttempts` cap, and context-aware jittered backoff (`ErrAuditConflictExhausted`), `UseNumber()` decoding for exact `int64 > 2^53` round-trips, `LastHash`/`LastTail` non-empty filtering, and `ListByTenantAfter` cursor pagination. |
| `featureflag.Store` (go-libs) | `FeatureFlagStore` | Flags keyed by flag key, overrides keyed by `(tenant_id, flag_key)`, unified Unicode/control key validation across all writes, and `SERVER-14322` concurrent upsert retry. |
| `idempotency.Store` (go-libs) | `IdempotencyStore` | Blank-key rejection (`ErrEmptyKey`), safe default TTLs (`DefaultLockTTL = 30s`, `DefaultResponseTTL = 24h`, rejecting negative TTLs with `ErrInvalidTTL`), server-time `$$NOW` locking/takeover, fenced `Save` (`ErrIdempotencyLockLost`), BSON-safe `[]headerKV` encoding for `$`-prefixed headers, and TTL index garbage collection. |

## Install

```bash
go get github.com/abeta-dev/go-app-kit/mongo
```

The submodule is versioned and tagged independently using Go's nested-module tag convention (`mongo/vX.Y.Z`) and requires a published `go-app-kit` root release.

## Wiring example

```go
import (
	"context"
	"time"

	"github.com/abeta-dev/go-app-kit/scheduler"
	akmongo "github.com/abeta-dev/go-app-kit/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func wire(ctx context.Context, uri, nodeID string) (*scheduler.Scheduler, error) {
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		return nil, err
	}
	db := client.Database("app")

	// One-time (idempotent) index creation, e.g. in a migration step.
	if err := akmongo.EnsureLeaseIndexes(ctx, db.Collection(akmongo.DefaultLeaseCollection)); err != nil {
		return nil, err
	}

	leases, err := akmongo.NewLeaseStore(db.Collection(akmongo.DefaultLeaseCollection))
	if err != nil {
		return nil, err
	}
	return scheduler.NewScheduler(leases, nodeID, scheduler.WithJitter(5*time.Second))
}
```

Outbox relay: `store, _ := akmongo.NewOutboxStore(db.Collection(akmongo.DefaultOutboxCollection))` then pass `store` to `outbox.NewRelay` (it satisfies `RelayStore`; enqueue through `store.Enqueue` or `store.EnqueueCoalesceAppend`, and call `store.GetCoalescedItems(ctx, event.ID, opts.Field, &items)` inside your publisher to read burst-coalesced entries since `outbox.Event` carries only the latest `Payload`). Audit: `audit.NewRecorder(auditStore)` or `auditStore.AppendWithRetry(ctx, tenantID, 0, buildFn)`. Driver error helpers: `akmongo.IsDuplicateKey(err)` and `akmongo.IsNotFound(err)`.

## Indexes

Every store ships an `Ensure*Indexes` helper (`EnsureLeaseIndexes`, `EnsureOutboxIndexes`, `EnsureAuditIndexes`, `EnsureFeatureFlagIndexes`, `EnsureIdempotencyIndexes`). `EnsureOutboxIndexes` is required for `DedupeKey` coalescing correctness under concurrency (it creates the partial unique index on `PENDING` events). For tamper-resistance grant the application role `insert`/`find` only on the audit collection.

## Testing

- Unit tests drive each store through narrow unexported persistence seams (`appendReader` / `collection`) with scripted fakes (no server needed, `>= 90.0%` offline coverage enforced by `scripts/check_submodules.sh`).
- Integration tests (`-tags=integration`) run against a live MongoDB, skip cleanly when `MONGO_TEST_URL` is unset offline, and fail loudly when `REQUIRE_INTEGRATION=1` is set and `MONGO_TEST_URL` is missing or unreachable:

```bash
MONGO_TEST_URL=mongodb://localhost:27017 REQUIRE_INTEGRATION=1 go test -race -tags=integration -cover ./...
```

CI runs them against `mongo:7` and requires `100.0%` statement coverage (`scripts/check_submodules.sh`), plus `golangci-lint`, `govulncheck`, CycloneDX SBOM, and CodeQL manual builds across root and all nested submodules.
