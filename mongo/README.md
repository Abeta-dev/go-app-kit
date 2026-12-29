# `mongo`

> Optional adapter submodule (own `go.mod`): `github.com/abeta-dev/go-app-kit/mongo`, built on `go.mongodb.org/mongo-driver/v2`. The root `go-app-kit` module never imports or requires the MongoDB driver.

MongoDB implementations of the go-app-kit persistence ports, client bootstrap/health helpers (`Connect`, `Ping`), and generic driver telemetry (`MetricsMonitor`) so multi-replica services can back scheduler leases, outbox relays, audit chains, push device registrations, token/subject revocations, runtime settings, single-use OAuth CSRF states, cache-eviction epochs, idempotency keys, and feature flags in MongoDB instead of process-local in-memory stores.

| Port / Capability | Adapter | Notes |
| :--- | :--- | :--- |
| `scheduler.LeaseStore` + `scheduler.LeaseRenewer` | `LeaseStore` | One document per job, acquired atomically with sub-ms TTL rounding; uses MongoDB server `$$NOW` / `$dateAdd` in `Renew` and zero-`now` `TryAcquire` when no custom test clock is injected. |
| `outbox.RelayStore` + `outbox.Enqueuer` + `outbox.Rescheduler` | `OutboxStore` | ESR-compliant partial polling indexes (`PENDING`, oldest-due `{status: 1, next_retry_at: 1}`, and expired `PROCESSING`), atomic `findOneAndUpdate` leasing with server `$$NOW` and bounded `limit`, partial-batch preservation on mid-loop errors, UUID lease-token + terminal-status fencing, context-aware bounded `DedupeKey` coalescing retries, atomic `$push`/`$slice` burst coalescing (`EnqueueCoalesceAppend`, `CoalesceAppendOptions`) with companion array reader (`GetCoalescedItems`), pending cancellation (`CancelPendingByDedupeKey`, `CancelPendingBySubject`, `CancelPendingByFilter` marshaling once to `bson.Raw` and validating every serialized element, array item, `$comment` value, and BSON type against `$where`/`$function`/`$accumulator`/`$expr`/`$jsonSchema`/`$regex` and BSON regex/JavaScript values), partial-indexed backlog lag probing (`OldestDuePendingAt`), and livelock protection. |
| `audit.Store` + `audit.TailLoader` | `AuditStore` | Append-only by construction (depends strictly on narrow `appendReader` seam); implements `audit.TailLoader` (`LastTail` returning `(Hash, CreatedAt, ID)` for recorder clock-skew clamping), assigns monotonic UUIDv7 `order_id` for same-microsecond ordering, refuses mutating `ID`/`CreatedAt` on pre-hashed events (`ErrInvalidHashedEvent`), partial unique `(tenant_id, prev_hash)` fork protection, `AppendWithRetry` conflict-retry loop scoped strictly to `(tenant_id, prev_hash)` `E11000` conflicts (failing fast on `_id` collisions) with clock-skew-safe monotonic `order_id` clamping, fail-closed `ErrTenantMismatch`, `MaxAuditAppendAttempts` cap, and context-aware jittered backoff (`ErrAuditConflictExhausted`), `UseNumber()` decoding for exact `int64 > 2^53` round-trips, `LastHash`/`LastTail` non-empty filtering, forward `ListByTenant`/`ListByTenantAfter` cursor pagination, and reverse-chronological `ListFiltered` (`AuditFilter`, `order_id: -1`, optional UTC `From`/`To` inclusive `created_at_us` bounds returning `ErrInvalidTimeRange` if `From > To`, optional `regexp.QuoteMeta`-escaped case-insensitive literal substring `Query` bounded by `MaxAuditQueryLength` bytes / valid UTF-8 / no NUL returning `ErrInvalidAuditQuery` across `action`/`actor_id`/`entity_type`/`entity_id`, `$lt: BeforeOrderID` returning `nextBeforeOrderID`, required `TenantID` returning `ErrEmptyTenantID`, default limit `50` / max `500`). |
| `notifications.PushDeviceStore` | `PushDeviceStore` | Validates and normalizes registrations via `notifications.NormalizePushDevice`, enforces atomic unique `(tenant_id, device_id)` ownership rebinding via `FindOneAndUpdate` (`$set`/`$unset`/`$setOnInsert` clearing `revoked_at`, `failure_count`, and stale opposite-transport credentials while preserving `_id` and `created_at` on update, with 3-attempt bounded `SERVER-14322` retry), owner-scoped idempotent `RevokeDevice` preserving original `revoked_at`, ESR-indexed `device_id`-ordered `ListActiveDevices`, and DPDP/GDPR account erasure via `DeleteUserDevices`. Indexes: unique `(tenant_id, device_id)` and lookup `(tenant_id, user_id, revoked_at, device_id)` via `EnsureIndexes` / `EnsurePushDeviceIndexes`. |
| `featureflag.Store` (go-libs) | `FeatureFlagStore` | Flags keyed by flag key, overrides keyed by `(tenant_id, flag_key)`, unified Unicode/control key validation across all writes, and `SERVER-14322` concurrent upsert retry. |
| `idempotency.Store` (go-libs) | `IdempotencyStore` | Blank-key rejection (`ErrEmptyKey`), safe default TTLs (`DefaultLockTTL = 30s`, `DefaultResponseTTL = 24h`, rejecting negative TTLs with `ErrInvalidTTL`), server-time `$$NOW` locking/takeover, fenced `Save` (`ErrIdempotencyLockLost`), BSON-safe `[]headerKV` encoding for `$`-prefixed headers, and TTL index garbage collection. |
| `revocation.Backend` + `revocation.SubjectRevocationStore` (go-libs) | `RevocationStore` | Fail-closed reads (`IsRevoked`/`SubjectRevokedAt` return `(true, err)` on errors), unique `(kind, id)` lookup index + `expireAfterSeconds: 0` TTL index on `expires_at` (`EnsureRevocationIndexes`), permanent revocations omit `expires_at` via `$$REMOVE`, atomic aggregation-pipeline monotonic writes (never downgrading `revoked_at` or shortening `expires_at`, with legacy-doc fallback and BSON date type guard), server-time `$$NOW` expiration filtering on reads, nanosecond `SubjectRevokedAt` precision, and bounded context-aware `SERVER-14322` concurrent upsert retry. |
| `runtimesettings.Source` (go-libs) + CRUD & CAS | `RuntimeSettingsStore` | Implements `runtimesettings.Source` (`Load`) directly alongside writable `Set` (atomic `$inc: {version: 1}`, server `$currentDate`, 3-attempt `SERVER-14322` retry), optimistic CAS `SetIfVersion` (`ErrSettingVersionConflict`, `$literal` injection safety), `Delete`, `GetEntry`, and sorted `ListEntries` (`RuntimeSettingRecord` with secret-redacted `String`/`GoString`), keyed by setting name (`_id`) with nil-receiver and key guards (`ErrEmptySettingKey`/`ErrInvalidSettingKey`). |
| `oauthstate.StateStore` (go-libs) | `OAuthStateStore` | Implements `oauthstate.StateStore` directly (including `oauthstate.SealedStore`); stores only the lowercase SHA-256 hex digest of the raw state token as `_id` (never plaintext at rest), uses server `$$NOW`/`$dateAdd` timestamps by default, creates an `expireAfterSeconds: 0` TTL index on `expires_at` (`EnsureIndexes` / `EnsureOAuthStateIndexes`), aligns `ErrEmptyOAuthState` (`= oauthstate.ErrEmptyState`), `ErrInvalidOAuthStateTTL` (`= oauthstate.ErrInvalidTTL`), and `ErrOAuthStateNotFound` (`= oauthstate.ErrStateNotFound`), rejects duplicate tokens (`ErrOAuthStateExists`), and atomically redeems unexpired tokens once via `FindOneAndDelete` guarded by `{expires_at: {$type: "date"}}` + `$gt: $$NOW`. |
| `cacheepoch.Store` (go-libs) | `CacheEpochStore` | Implements `cacheepoch.Store` directly (including `cacheepoch.Service`); tracks monotonic global (`_id: "global"`) and per-user (`_id: "user:" + userID`, aligning `ErrEmptyUserID = cacheepoch.ErrEmptyUserID` and rejecting control IDs with `ErrInvalidUserID`) counters via atomic `FindOneAndUpdate` (`$inc: {epoch: 1}`, `$currentDate: {updated_at: true}`, `upsert: true`, `ReturnDocument: After`) with fail-closed `ErrCorruptCacheEpoch`, bounded context-aware `SERVER-14322` retry (`BumpGlobal`, `BumpUser`), and single-query `ReadEpochs` returning `0` for absent counters. |
| Client bootstrap & health | `Connect`, `Ping` | Configurable MongoDB v2 client factory (`WithAppName`, `WithMaxPoolSize`, `WithMinPoolSize`, `WithConnectTimeout`, `WithTimeout`, `WithNilSliceAsEmpty`, `WithServerAPI`, `WithMonitor`, `WithPoolMonitor`, `WithSkipPing`), preserves URI parameters when unset, redacts URI credentials on errors, enforces `MinPoolSize <= MaxPoolSize` unconditionally, bounds deadline-less startup `Ping` by `ConnectTimeout`, disconnects cleanly on failed startup `Ping`, and provides primary-read-preference `Ping(ctx, pinger)` health helper (`Pinger`). |
| Command & pool telemetry | `MetricsMonitor` | Nil-safe generic `event.CommandMonitor` + `event.PoolMonitor` (`NewMetricsMonitor`, `WithDurationBuckets`, `WithMaxTrackedCommands`) using `RWMutex` command lookup, command-name sanitization, consistent totals (`Started`, `Succeeded`, `Failed`), bounded per-command cumulative latency histograms (`CommandMetrics`, `DurationBucket`), `ConnectionPoolClosed` cleanup, and bounded CMAP connection-pool gauges (`DefaultMaxTrackedPoolConns`, `PoolMetrics`: `InUse`, `Available`, `Created`, `Closed`, `WaitCount`, `WaitDurationNanos`, `CheckOutFailed`, `PoolClearedTotal`) exposed via immutable `MetricsSnapshot` (`Snapshot()`). |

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
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func wire(ctx context.Context, uri, nodeID string) (*scheduler.Scheduler, *akmongo.MetricsMonitor, error) {
	mon := akmongo.NewMetricsMonitor()
	client, err := akmongo.Connect(ctx, uri,
		akmongo.WithAppName("worker-svc"),
		akmongo.WithMaxPoolSize(32),
		akmongo.WithMinPoolSize(4),
		akmongo.WithConnectTimeout(5*time.Second),
		akmongo.WithServerAPI(options.ServerAPI(options.ServerAPIVersion1)),
		akmongo.WithMonitor(mon.CommandMonitor()),
		akmongo.WithPoolMonitor(mon.PoolMonitor()),
	)
	if err != nil {
		return nil, nil, err
	}
	db := client.Database("app")

	// One-time (idempotent) index creation, e.g. in a migration step.
	if err := akmongo.EnsureLeaseIndexes(ctx, db.Collection(akmongo.DefaultLeaseCollection)); err != nil {
		return nil, nil, err
	}

	leases, err := akmongo.NewLeaseStore(db.Collection(akmongo.DefaultLeaseCollection))
	if err != nil {
		return nil, nil, err
	}
	sched, err := scheduler.NewScheduler(leases, nodeID, scheduler.WithJitter(5*time.Second))
	return sched, mon, err
}
```

Outbox relay: `store, _ := akmongo.NewOutboxStore(db.Collection(akmongo.DefaultOutboxCollection))` then pass `store` to `outbox.NewRelay` (it satisfies `RelayStore`; enqueue through `store.Enqueue` or `store.EnqueueCoalesceAppend`, and call `store.GetCoalescedItems(ctx, event.ID, opts.Field, &items)` inside your publisher to read burst-coalesced entries since `outbox.Event` carries only the latest `Payload`). Audit: `audit.NewRecorder(auditStore, audit.WithHashKey(hashKey))` (a hash key or an explicit `audit.WithHashVersion` is required), `auditStore.AppendWithRetry(ctx, tenantID, 0, buildFn)`, or newest-first filtered browsing via `auditStore.ListFiltered(ctx, akmongo.AuditFilter{TenantID: tenantID, Limit: 50})`. Push devices: `pushStore, _ := akmongo.NewPushDeviceStore(db.Collection(akmongo.DefaultPushDeviceCollection))`, `pushStore.EnsureIndexes(ctx)`, then pass `pushStore` directly into `notifications.NewPushDispatcher` (and call `pushStore.DeleteUserDevices(ctx, tenantID, userID)` in DPDP/GDPR erasure steps). Revocations: `revStore, _ := akmongo.NewRevocationStore(db.Collection(akmongo.DefaultRevocationCollection))` wired directly into `revocation.NewChecker(revStore)`. Runtime settings: `settingsStore, _ := akmongo.NewRuntimeSettingsStore(db.Collection(akmongo.DefaultRuntimeSettingsCollection))` wired directly into `runtimesettings.New(settingsStore)`. OAuth states: `oauthStore, _ := akmongo.NewOAuthStateStore(db.Collection(akmongo.DefaultOAuthStateCollection))`, `oauthStore.EnsureIndexes(ctx)`, `oauthStore.Save(ctx, rawState, payload, ttl)`, `oauthStore.Consume(ctx, rawState)`. Cache epochs: `epochStore, _ := akmongo.NewCacheEpochStore(db.Collection(akmongo.DefaultCacheEpochCollection))` with `BumpGlobal`, `BumpUser`, and `ReadEpochs`. Driver error helpers: `akmongo.IsDuplicateKey(err)` and `akmongo.IsNotFound(err)`.

## Indexes

Every store requiring secondary or TTL indexes ships an `Ensure*Indexes` helper (`EnsureLeaseIndexes`, `EnsureOutboxIndexes`, `EnsureAuditIndexes`, `EnsurePushDeviceIndexes` / `(*PushDeviceStore).EnsureIndexes`, `EnsureFeatureFlagIndexes`, `EnsureIdempotencyIndexes`, `EnsureRevocationIndexes`, and `EnsureOAuthStateIndexes` / `(*OAuthStateStore).EnsureIndexes`). `RuntimeSettingsStore` and `CacheEpochStore` key exclusively on MongoDB's built-in unique `_id` index. `EnsureOutboxIndexes` is required for `DedupeKey` coalescing correctness under concurrency (it creates the partial unique index on `PENDING` events). `EnsureRevocationIndexes` creates the unique `(kind, id)` lookup index and `expireAfterSeconds: 0` TTL index on `expires_at`, and `EnsureOAuthStateIndexes` / `(*OAuthStateStore).EnsureIndexes` creates the `expireAfterSeconds: 0` TTL index on `expires_at`. For tamper-resistance grant the application role `insert`/`find` only on the audit collection.

## Testing

- Unit tests drive each store through narrow unexported persistence seams (`appendReader` / `collection`) with scripted fakes (no server needed, `>= 90.0%` offline coverage enforced by `scripts/check_submodules.sh`).
- Integration tests (`-tags=integration`) run against a live MongoDB, skip cleanly when `MONGO_TEST_URL` is unset offline, and fail loudly when `REQUIRE_INTEGRATION=1` is set and `MONGO_TEST_URL` is missing or unreachable:

```bash
MONGO_TEST_URL=mongodb://localhost:27017 REQUIRE_INTEGRATION=1 go test -race -tags=integration -cover ./...
```

CI runs them against `mongo:7` and requires `100.0%` statement coverage (`scripts/check_submodules.sh`), plus `golangci-lint`, `govulncheck`, CycloneDX SBOM, and CodeQL manual builds across root and all nested submodules.
