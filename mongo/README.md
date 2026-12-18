# `mongo`

> Optional adapter submodule (own `go.mod`): `github.com/abeta-dev/go-app-kit/mongo`, built on `go.mongodb.org/mongo-driver/v2`. The root `go-app-kit` module never imports or requires the MongoDB driver.

MongoDB implementations of the go-app-kit persistence ports so a multi-replica service can run scheduler workers, outbox relays, audit chains, idempotency and feature flags on MongoDB without any in-memory state.

| Port | Adapter | Notes |
| :--- | :--- | :--- |
| `scheduler.LeaseStore` + `scheduler.LeaseRenewer` | `LeaseStore` | One document per job, acquired by a single conditional upsert; `Renew`/`Release` are fenced by `node_id`. |
| `outbox.RelayStore` + `outbox.Enqueuer` + `outbox.Rescheduler` | `OutboxStore` | Atomic per-event `findOneAndUpdate` leasing with UUID lease-token fencing, `DedupeKey` coalescing of `PENDING` events (partial unique index) and PostgreSQL-parity livelock protection. |
| `audit.Store` | `AuditStore` | Append-only; stores the canonical JSON envelope (microsecond-exact) so `audit.VerifyChainV2` over `ListByTenant` matches write-time hashes; `LastHash` resolves the per-tenant tail. |
| `featureflag.Store` (go-libs) | `FeatureFlagStore` | Flags keyed by flag key, overrides keyed by `(tenant_id, flag_key)`. |
| `idempotency.Store` (go-libs) | `IdempotencyStore` | Unique-`_id` two-phase lock, expired lock / expired response takeover, TTL index garbage collection. |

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

Outbox relay: `store, _ := akmongo.NewOutboxStore(db.Collection(akmongo.DefaultOutboxCollection))` then pass `store` to `outbox.NewRelay` (it satisfies `RelayStore`; enqueue through `store.Enqueue`). Audit: `audit.NewRecorder(auditStore)`.

## Indexes

Every store ships an `Ensure*Indexes` helper (`EnsureLeaseIndexes`, `EnsureOutboxIndexes`, `EnsureAuditIndexes`, `EnsureFeatureFlagIndexes`, `EnsureIdempotencyIndexes`). `EnsureOutboxIndexes` is required for `DedupeKey` coalescing correctness under concurrency (it creates the partial unique index on `PENDING` events). For tamper-resistance grant the application role `insert`/`find` only on the audit collection.

## Testing

- Unit tests drive each store through an unexported collection seam with scripted fakes (no server needed).
- Integration tests (`-tags=integration`) run against a live MongoDB and skip cleanly when `MONGO_TEST_URL` is unset:

```bash
MONGO_TEST_URL=mongodb://localhost:27017 go test -race -tags=integration -cover ./...
```

CI runs them against `mongo:7` and requires `100.0%` statement coverage (`scripts/check_submodules.sh`).
