---
name: go-app-kit-dataport
description: "Run staged CSV data migrations with dry-run validation, FSM-enforced lifecycle transitions (dry_run -> committed -> rolled_back), and reversible rollbacks using github.com/abeta-dev/go-app-kit/dataport. Use when building two-phase CSV bulk imports, row exception reporting, partial-commit skip policies, or compensating rollbacks."
---

# `go-app-kit/dataport` — Staged CSV Data Migration & Lifecycle FSM Subskill

Use this lightweight leaf package (built atop `go-libs/csvimport` and `go-libs/fsm`) to separate bounded CSV validation (`DryRun`) from live persistence (`Commit`) and compensating reversal (`Rollback`).

## 1. Core API (`Engine[T]`, `DryRun`, `Commit`, `Rollback`, `NewLifecycleMachine`)

```go
import (
	"github.com/abeta-dev/go-app-kit/dataport"
	"github.com/abeta-dev/go-libs/csvimport"
)

store := dataport.NewMemoryJobStore()
engine, err := dataport.NewEngine(store, validateRow,
	dataport.WithClock[MyRecord](clockFn),
	dataport.WithIDGenerator[MyRecord](idGenFn),
)

// Phase 1: Dry-Run (validates rows and saves StatusDryRun job without live writes)
dryRun, err := engine.DryRun(ctx, reader, dataport.DryRunOptions{
	Dataset:    "accounts",
	Filename:   "accounts.csv",
	Columns:    specs,
	CSVOptions: csvimport.DefaultOptions(),
})

// Phase 2: Commit (dry_run -> committed via go-libs/fsm)
committed, err := engine.Commit(ctx, dryRun.Job.ID, dryRun.ValidRecords, commitFn,
	dataport.CommitOptions{SkipInvalid: false},
)

// Phase 3: Rollback (committed -> rolled_back via go-libs/fsm)
rolledBack, err := engine.Rollback(ctx, committed.ID, "duplicate upstream extract", rollbackFn)
```

## 2. Lifecycle & Concurrency Invariants

- **Strict FSM Transitions (`NewLifecycleMachine`)**: Permits only `dry_run -> committed` (`ActionCommit`) and `committed -> rolled_back` (`ActionRollback`); rejects `dry_run -> rolled_back`, `committed -> dry_run`, duplicate commits, and any transition out of `rolled_back` with `ErrInvalidTransition`.
- **Exception, Empty-Batch & RecordsDigest TOCTOU Guards**: `DryRun` computes and persists a canonical SHA-256 `Job.RecordsDigest` alongside `ValidCount`; `Commit` blocks with `ErrHasRowExceptions` when `job.ErrorCount > 0` and `CommitOptions.SkipInvalid` is `false`, `ErrNoValidRows` when `len(records) == 0`, and `ErrRecordsDigestMismatch` if record count or digest diverges from `DryRun` before invoking `CommitFunc`.
- **Per-Job Serialization, Detached Persistence & Atomic CAS**: `Engine` serializes concurrent `Commit`/`Rollback` transitions on the same `jobID` without blocking unrelated jobs, persists final `StatusCommitted`/`StatusRolledBack` states via bounded `context.WithoutCancel` (using optional `CompareAndSwapJobStore` when implemented by `JobStore`, including `MemoryJobStore`), and `MemoryJobStore` deep-clones `Exceptions`, `CommittedIDs`, and pointer timestamps (`CommittedAt`, `RolledBackAt`).
- **Sentinel Errors**: `ErrJobNotFound`, `ErrInvalidTransition`, `ErrNoValidRows`, `ErrHasRowExceptions`, `ErrInvalidDataset`, `ErrInvalidJobID`, `ErrNilStore`, `ErrNilValidator`, `ErrNilCommitter`, `ErrNilRollbacker`, `ErrRecordsDigestMismatch`.
- **Isolation Invariant**: Lightweight leaf package (zero sibling `go-app-kit` imports, zero `pgx`, zero `gin`, zero `go-fintech-india`, `100.0%` statement coverage).
