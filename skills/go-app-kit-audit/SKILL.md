---
name: go-app-kit-audit
description: "Record and cryptographically verify tamper-evident compliance audit trails and field-level JSON state diffs using github.com/abeta-dev/go-app-kit/audit (driver-agnostic Store, MemoryStore, SHA-256 v2 ComputeHashV2/VerifyChainV2, keyed HMAC-SHA256 v3 WithHashKey/ComputeHashV3/VerifyChainV3) and github.com/abeta-dev/go-app-kit/audit/pgstore (PostgreSQL range partitioning). Use when tracking entity mutations, computing before/after state diffs, verifying SHA-256 v2/v1 or keyed HMAC-SHA256 v3 audit hash chains, or applying append-only PostgreSQL audit DDL."
---

# `go-app-kit/audit` — Partitioned Compliance Audit Trail Subskill

Use this skill when implementing compliance audit logging and automated before/after JSON state diffing with `github.com/abeta-dev/go-app-kit/audit`.

## 1. Required PostgreSQL Schema (`audit/ddl/001_audit_logs.sql`)

Apply `audit/ddl/001_audit_logs.sql` to provision:
- `audit_logs` partitioned by `RANGE (created_at)` for zero-downtime retention management.
- `trg_prevent_audit_log_modification`: PostgreSQL trigger that rejects `UPDATE` and `DELETE` statements on `audit_logs`, enforcing an immutable append-only ledger.

---

## 2. Context Enrichment & Recording Mutations

Attach actor identity, client IP, and reason metadata to `context.Context` in HTTP middleware, then create and record audit events in domain handlers:

```go
import (
	"context"
	"github.com/abeta-dev/go-app-kit/audit"
	auditpg "github.com/abeta-dev/go-app-kit/audit/pgstore"
)

// 1. Enrich context in auth/request middleware
ctx = audit.ContextWithActor(ctx, audit.Actor{
	ID:        "user-42",
	Role:      "USER",
	IPAddress: clientIP,
})
ctx = audit.WithComment(ctx, "Approved credit note adjustment")

// 2. Initialize PostgreSQL recorder (or use audit.NewRecorder(audit.NewMemoryStore(), ...) for tests/custom stores)
// Note: legacy audit.NewPGRecorder was removed in v0.18.0; use audit/pgstore.NewRecorder.
// A hash key (keyed HashVersionV3) or an explicit audit.WithHashVersion is required;
// without either, NewRecorder fails with audit.ErrHashKeyRequired.
recorder, err := auditpg.NewRecorder(auditpg.Config{
	DB:        pgPool,
	Workers:   4,
	QueueSize: 128,
}, audit.WithHashKey(audit.HashKey{ID: "audit-2027-01", Secret: auditKey})) // auditKey: >= 32 bytes from a secret manager
if err != nil {
	return err
}
defer recorder.Close()

// 3. Compute field-level JSON diff (beforeState vs afterState) and record
evt := audit.NewEvent(
	ctx,
	"INVOICE_STATUS_CHANGE",
	"Invoice",
	invoiceID,
	beforeInvoice, // map[string]any (pass nil for CREATE)
	afterInvoice,  // map[string]any (pass nil for DELETE)
)

// Non-blocking async persistence via bounded workerpool:
if err := recorder.RecordAsync(evt); err != nil {
	// fallback or log queue saturation
}
```

---

## 3. Standalone Field-Level Diffing (`ComputeDiff`), V2/V1 Hash Chaining & Tamper Verification

- Call `audit.ComputeDiff(oldState, newState)` directly to inspect property changes (`map[string]audit.FieldDiff{Old, New}`) for custom validation or change-log UI views.
- `audit.NewRecorder` (and `audit/pgstore.NewRecorder`) has no unkeyed default: it requires `audit.WithHashKey` (keyed `audit.HashVersionV3`) or an explicit `audit.WithHashVersion(...)` / `pgstore.Config.HashVersion`, and otherwise fails closed with `audit.ErrHashKeyRequired` (wrapping `audit.ErrMissingHashKey`). Never generate a bare `audit.NewRecorder(store)`; use `audit.WithHashVersion(audit.HashVersionV2)` only to continue an existing unkeyed chain. It generates monotonic UUIDv7 IDs with strictly non-decreasing per-tenant `(CreatedAt, ID)` clamped against persisted `TailLoader` coordinates under per-tenant cancelable locks (plus automatic PostgreSQL 64-bit table-namespaced `pg_advisory_xact_lock(hashtextextended($1, 0))` multi-replica serialization via `ChainLocker` when backed by `*pgxpool.Pool`/`*pgx.Conn`), and computes domain-separated length-prefixed framing (`ComputeHashV2`) over `PrevHash`, `ID`, `TenantID`, `Action`, `EntityType`, `EntityID`, full `Actor`, `Comment`, `CreatedAt`, canonical `UseNumber()` + `O(N)` decimal JSON of `BeforeState`, `AfterState`, `Diff`, and `Metadata` (including authenticated `MetadataHashEpochKey` `"hash_epoch"`). Cold-start tail hashes are loaded from the store, invalidated on append/commit error, and only advanced after commit succeeds. Use `audit/pgstore.DecodeJSONMap` / `audit/pgstore.DecodeDiff` when rehydrating PostgreSQL JSONB columns so `int64 > 2^53` and PostgreSQL decimal formatting survive round-trip verification.
- Call `audit.VerifyChainV2(events, initialPrevHash)` for v2 chains, `audit.VerifyChain(events, initialPrevHash)` for legacy v1 chains, `audit.VerifyChainAcrossEpochs(events, initialPrevHash)` for full migrated chains, or `audit.VerifyChainAcrossEpochsFrom(events, prev.LastHash, prev.FinalVersion)` for paginated cross-epoch verification (marking the first v2 event with `audit.MetadataHashEpochKey: audit.HashEpochV1ToV2`; any monotonic `HashVersion` downgrade fails with `ErrHashVersionDowngrade`). Use `audit.ResolveHashVersion` and `audit.ComputeHashForVersion` for per-event version dispatch.
- Unkeyed v1/v2 hashes can be recomputed by anyone who can write to the audit table. When that matters, pass `audit.WithHashKey(audit.HashKey{ID, Secret})` (non-zero secret of at least `audit.MinHashKeySize` = 32 bytes, kept outside the database; eagerly cloned by `WithHashKey`, omitted from JSON via `json:"-"`, and redacted in `fmt`/`slog`) to `audit.NewRecorder` or `audit/pgstore.NewRecorder`; events are chained with keyed `audit.HashVersionV3` (HMAC-SHA256) and record `Metadata[audit.MetadataHashKeyIDKey]`. Verify with `audit.VerifyChainV3(events, prev, keys...)` or `audit.VerifyChainAcrossEpochsWithKeys(events, prev, prevVersion, keys...)`, passing every key still in use after a rotation and `audit.HashVersionV3` as `prevVersion` for segments written after the switch. Calling `VerifyChainV3`, `VerifyChainAcrossEpochsWithKeys(..., audit.HashVersionV3)` without keys, or unkeyed `VerifyChainAcrossEpochsFrom(..., audit.HashVersionV3)` fails closed upfront with `audit.ErrMissingHashKey` (`FailedIndex == -1`); keyed `HashVersionV3` digest mismatches intentionally leave `ChainVerification.ExpectedHash == ""` to prevent a chosen-message HMAC signing oracle. **Mixed `v2 -> v3` scan requirement**: when verifying a mixed chain starting at `initialVersion == 0`, callers MUST also assert `res.FinalVersion == audit.HashVersionV3` (and compare `res.LastHash` against an external tail anchor stored outside the audit database to detect truncation) so rewriting all v3 rows back to unkeyed v2 digests cannot silently pass.

```go
// Rehydrated rows from audit_logs (ordered chronologically), chained with
// audit.WithHashKey: verify with every key still in use after a rotation.
res := audit.VerifyChainV3(events, "", hashKey)
if !res.Valid {
	// Inspect res.FailedIndex, res.FailedEventID, res.ExpectedHash, res.ActualHash, and res.Err
	return fmt.Errorf("audit chain failed at index %d (%s): %w", res.FailedIndex, res.FailedEventID, res.Err)
}
```
