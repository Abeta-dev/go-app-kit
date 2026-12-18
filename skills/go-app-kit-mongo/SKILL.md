---
name: go-app-kit-mongo
description: "Wire MongoDB (mongo-driver/v2) adapters for go-app-kit: multi-replica scheduler leases (LeaseStore with Renew), outbox relay store with lease fencing and DedupeKey coalescing, append-only audit store with chain tail and listing, idempotency and feature-flag stores. Use when a service replaces in-memory leases/outbox/audit/idempotency with MongoDB-backed stores via github.com/abeta-dev/go-app-kit/mongo."
---

# `go-app-kit/mongo` — MongoDB Adapter Submodule Subskill

`github.com/abeta-dev/go-app-kit/mongo` is a **separate Go module** (own `go.mod`, `go.mongodb.org/mongo-driver/v2`). The root module must never import or require the driver; `scripts/check_submodules.sh` enforces this.

## 1. Guarantees

- **Scheduler (`LeaseStore`)**: `TryAcquire` is one conditional upsert (`_id = job`, filter `expires_at <= now OR node_id = holder`); a live foreign lease surfaces as a duplicate-key error mapped to `(false, nil)`. `Renew` only extends an unexpired lease held by the caller; `Release` deletes only the caller's lease. Satisfies `scheduler.LeaseStore` and `scheduler.LeaseRenewer`.
- **Outbox (`OutboxStore`)**: one atomic `findOneAndUpdate` per leased event (oldest `created_at` first), fresh UUID `lease_token`, expired `PROCESSING` rows are reclaimed. `MarkPublished`/`MarkFailed`/`Reschedule` match on `lease_token` when supplied and return `outbox.ErrLeaseExpired` otherwise. `DedupeKey` coalesces `PENDING` events through a partial unique index (`EnsureOutboxIndexes` is mandatory); a retry that collides with a newer `PENDING` row clears `dedupe_key` instead of livelocking.
- **Audit (`AuditStore`)**: append-only (no update/delete API). Stores the JSON envelope plus `created_at_us` (int64 microseconds) because BSON dates are millisecond-precise and the chain hash covers nanosecond timestamps. `ListByTenant` returns chain-ordered events for `audit.VerifyChainV2`.
- **Idempotency (`IdempotencyStore`)** and **feature flags (`FeatureFlagStore`)** implement the `go-libs` `idempotency.Store` / `featureflag.Store` ports.

## 2. Architecture

Stores depend on an unexported `collection` seam (`insertOne`, `updateOne`, `findOne`, `findOneAndUpdate`, `deleteOne`, `find`); `driverCollection` is the only file touching `*mongo.Collection`. Add new stores by composing the seam, never by calling the driver directly.

## 3. Verification

```bash
cd mongo && go test -race ./...                                   # unit (fakes), integration skipped
MONGO_TEST_URL=mongodb://localhost:27017 REQUIRE_INTEGRATION=1 ./scripts/check_submodules.sh   # from repo root: 100.0% with live MongoDB
```

Public constructors take `*mongo.Collection` and return `ErrNilCollection` for nil. Keep every doc and test path-agnostic (no host-local paths).
