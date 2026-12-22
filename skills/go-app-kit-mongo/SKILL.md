---
name: go-app-kit-mongo
description: "Wire MongoDB (mongo-driver/v2) adapters for go-app-kit: multi-replica scheduler leases (LeaseStore with Renew), outbox relay store with lease fencing and DedupeKey coalescing, append-only audit store with chain tail and listing, idempotency and feature-flag stores. Use when a service replaces in-memory leases/outbox/audit/idempotency with MongoDB-backed stores via github.com/abeta-dev/go-app-kit/mongo."
---

# `go-app-kit/mongo` — MongoDB Adapter Submodule Subskill

`github.com/abeta-dev/go-app-kit/mongo` is a **separate Go module** (own `go.mod`, `go.mongodb.org/mongo-driver/v2`). The root module must never import or require the driver; `scripts/check_submodules.sh` enforces this.

## 1. Guarantees

- **Scheduler (`LeaseStore`)**: `TryAcquire` rounds positive sub-ms TTLs up to whole ms and uses MongoDB server `$$NOW` / `$dateAdd` when `now` is zero and no test clock is injected; a live foreign lease surfaces as duplicate-key mapped to `(false, nil)`. `Renew` extends only an unexpired lease held by the caller (server `$$NOW` by default); `Release` deletes only the caller's lease. Satisfies `scheduler.LeaseStore` and `scheduler.LeaseRenewer`.
- **Outbox (`OutboxStore`)**: ESR partial indexes (`{status: 1, created_at: 1, next_retry_at: 1}` for `PENDING`, `{status: 1, next_retry_at: 1}` on `PENDING` for `OldestDuePendingAt`, `{status: 1, locked_until: 1, created_at: 1}` for `PROCESSING`), atomic `findOneAndUpdate` leasing with server `$$NOW` / `$dateAdd` by default, bounded `limit`, and mid-batch partial return preservation. `MarkPublished`/`MarkFailed`/`Reschedule` fence against terminal statuses (`PUBLISHED`/`DEAD_LETTER`) and `lease_token`. `DedupeKey` coalesces `PENDING` events via a context-aware bounded retry loop on the partial unique index (`EnsureOutboxIndexes` is mandatory); retry collisions clear `dedupe_key` instead of livelocking. `EnqueueCoalesceAppend` (`CoalesceAppendOptions`) atomically appends burst items via `$push` + `$each` + `$slice: -maxItems` (with optional `KeepInitialSchedule`); because `FetchPendingBatch`/`outbox.Relay` return only the latest `Event.Payload`, call `GetCoalescedItems(ctx, event.ID, opts.Field, &items)` inside your publisher to read the retained array. `CancelPendingByDedupeKey`, `CancelPendingBySubject`, and `CancelPendingByFilter` unconditionally `$and`-scope deletes to `status: "PENDING"` (marshaling filters once to `bson.Raw` and recursively validating every serialized element, array item, `$comment` value, and BSON type — rejecting empty/benign `$comment`-only filters with `ErrEmptyFilter` and `$where`/`$function`/`$accumulator`/`$expr`/`$jsonSchema`/`$regex`/BSON regex or JavaScript types/corrupt BSON/empty keys/empty logical clauses with `ErrUnsafeFilter` — before passing the validated `bson.Raw` bytes to `deleteMany`), and `OldestDuePendingAt` probes backlog lag via the `{status: 1, next_retry_at: 1}` partial index without scanning future-scheduled events or in-memory sorting.
- **Audit (`AuditStore`)**: Append-only by construction via the narrow `appendReader` seam (no update/delete methods), implementing both `audit.Store` and `audit.TailLoader` (`LastTail` returning `(Hash, CreatedAt, ID)` for recorder clock-skew clamping). Assigns monotonic UUIDv7 `order_id` for deterministic same-microsecond ordering, populates `uuid.Nil`/`CreatedAt` defaults only on unhashed events (failing closed with `ErrInvalidHashedEvent` if pre-hashed events omit `ID`/`CreatedAt`), enforces multi-replica fork protection via partial unique `{tenant_id: 1, prev_hash: 1}` (`hash > ""`), provides `AppendWithRetry` with clock-skew-safe monotonic `order_id` clamping past `prevOrderID`, fail-closed `ErrTenantMismatch`, `MaxAuditAppendAttempts` cap, and context-aware jittered backoff retrying strictly on `(tenant_id, prev_hash)` `E11000` chain-tail contention while failing fast on `_id` collisions (`ErrAuditConflictExhausted`), filters `hash > ""` in `LastHash`/`LastTail`, decodes with `json.NewDecoder` + `UseNumber()` for `int64 > 2^53` fidelity, and exposes bounded `ListByTenant` + keyset `ListByTenantAfter` pagination for `audit.VerifyChainV2`.
- **Driver Helpers**: Exported `IsDuplicateKey(err)` and `IsNotFound(err)` classify MongoDB duplicate-key (`E11000`) and `ErrNoDocuments` errors consistently across callers.
- **Idempotency (`IdempotencyStore`)**: Rejects blank keys (`ErrEmptyKey`), defaults to `DefaultLockTTL` (`30s`) and `DefaultResponseTTL` (`24h`) while rejecting negative TTLs (`ErrInvalidTTL`), uses server `$$NOW` / `$dateAdd` by default, fences `Save` to `IN_PROGRESS` (`ErrIdempotencyLockLost`), encodes headers as `[]headerKV` (safe for `$`-prefixed RFC 9110 headers), and omits raw keys from `ErrIdempotencyContended`.
- **Feature Flags (`FeatureFlagStore`)**: Shared Unicode/control `validateFlagKey` across `UpsertFlag`, `SetOverride`, and `DeleteOverride`, plus `SERVER-14322` `E11000` concurrent upsert retry in `SetOverride`.

## 2. Architecture

`AuditStore` depends strictly on the unexported `appendReader` seam (`insertOne`, `findOne`, `find`), while mutable stores depend on `collection` (embedding `appendReader` plus `updateOne`, `findOneAndUpdate`, `deleteOne`, `deleteMany`); `driverCollection` is the only file touching `*mongo.Collection`. Add new stores by composing the narrowest applicable seam, never by calling the driver directly.

## 3. Verification

```bash
cd mongo && go test -race -cover ./...                                        # unit (fakes), >= 90.0% floor
MONGO_TEST_URL=mongodb://localhost:27017 REQUIRE_INTEGRATION=1 ./scripts/check_submodules.sh   # 100.0% + fail-loudly on missing/unreachable MongoDB
```

Public constructors take `*mongo.Collection` and return `ErrNilCollection` for nil. Keep every doc and test path-agnostic (no host-local paths).
