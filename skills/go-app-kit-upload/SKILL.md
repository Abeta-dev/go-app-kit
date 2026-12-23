---
name: go-app-kit-upload
description: "Orchestrate two-phase staged secure file uploads with go-libs/fileguard content verification, R2-safe POST/PUT presigning, TOCTOU-safe promotion, antivirus scanning workers, and fail-closed legal-hold garbage collection using github.com/abeta-dev/go-app-kit/upload. Use when building secure media/document ingestion pipelines, quarantine workflows, or retention GC."
---

# `go-app-kit/upload` — Staged Secure Upload Pipeline Subskill

Use this lightweight leaf package (`go-libs/fileguard` + Go stdlib only) to manage end-to-end untrusted file ingestion (`pending -> scanning -> clean | quarantined | rejected -> deleted`) behind clean Strategy / Port-Adapter interfaces (`Store`, `ObjectStore`, `PostPresigner`, `AVScanner`, `LegalHoldChecker`).

## 1. Core API (`Pipeline`, `ScanWorker`, `GCWorker`, `MemoryStore`)

```go
import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/abeta-dev/go-app-kit/avscan"
	"github.com/abeta-dev/go-app-kit/upload"
)

store := upload.NewMemoryStore()

pipeline, err := upload.NewPipeline(upload.PipelineConfig{
	Store:   store,
	Objects: objectStoreAdapter, // wraps storage.ScopedStore into upload.ObjectStore
	Policy: upload.Policy{
		AllowedMIMEs:  []string{"image/png", "image/jpeg", "application/pdf"},
		MaxSizeBytes:  10 << 20,
		StageTTL:      15 * time.Minute,
		StagingPrefix: "private/staging",
		FinalPrefix:   "private/uploads",
		RequireAVScan: true,
	},
	EnqueueScan: func(ctx context.Context, rec upload.Record) error {
		return enqueueOutboxScanJob(ctx, rec.ID)
	},
})

// 1. Issue presigned staging slot (S3/MinIO POST policy or R2-safe Content-Length PUT)
staged, err := pipeline.Stage(ctx, upload.StageRequest{
	OwnerID:      "user-42",
	TenantID:     "org-7",
	Filename:     "invoice.pdf",
	DeclaredMIME: "application/pdf",
	SizeBytes:    20480,
})

// 2. Verify staged bytes via fileguard, check SHA-256, promote atomically, transition to StatusScanning
rec, err := pipeline.Complete(ctx, upload.CompleteRequest{
	UploadID:       staged.Record.ID,
	OwnerID:        "user-42",
	TenantID:       "org-7",
	ExpectedSHA256: clientSHA256Hex,
})

// 3. ScanWorker adapts avscan.Scanner cleanly via upload.AVScannerFunc
scanWorker, err := upload.NewScanWorker(upload.ScanWorkerConfig{
	Store:   store,
	Objects: objectStoreAdapter,
	Scanner: upload.AVScannerFunc(func(ctx context.Context, r io.Reader) (upload.AVVerdict, error) {
		res, serr := clamScanner.Scan(ctx, r)
		if errors.Is(serr, avscan.ErrInfected) {
			return upload.AVVerdict{Clean: false, Signature: res.Signature}, fmt.Errorf("%w: %w", upload.ErrMalwareDetected, serr)
		}
		return upload.AVVerdict{Clean: res.Clean, Signature: res.Signature}, serr
	}),
})
scanned, err := scanWorker.ProcessScan(ctx, rec.ID)

// 4. Legal-hold-aware GCWorker (fail-closed on checker errors)
gcWorker, err := upload.NewGCWorker(upload.GCWorkerConfig{
	Store:   store,
	Objects: objectStoreAdapter,
	LegalHold: upload.LegalHoldCheckerFunc(func(ctx context.Context, rec upload.Record) (bool, error) {
		return complianceService.IsHeld(ctx, rec.TenantID, rec.ID)
	}),
})
report, err := gcWorker.RunOnce(ctx)
```

## 2. Security, Concurrency & Isolation Invariants

- **Two-Phase Prefix Isolation, Fail-Closed Scoping & TOCTOU Protection**: `NewPipeline` rejects overlapping prefixes and any `public/` `StagingPrefix`; `Stage` rejects dangerous/mismatched filename extensions and percent-encoded key traversal. `Complete` enforces fail-closed `OwnerID`/`TenantID` binding and `StagingKey` prefix containment, checks optional `ObjectStatter.StatSize` before reading, bounds reads strictly at `MaxSizeBytes`, validates magic bytes/active markup/archives via `go-libs/fileguard`, verifies `ExpectedSHA256` in constant time, optionally runs `MetadataStripper` (re-verifying stripped bytes and rejecting staging on error), promotes via `ObjectStore.Promote(ctx, stagingKey, finalKey, stagedHash)` (rejecting staging on `ErrHashMismatch`), cleans up uncommitted promoted keys on `Store.Transition` failure or panic under `context.WithoutCancel` without deleting a concurrent CAS winner's live object, and deletes staging remnants.
- **R2-Safe Presign & `private, no-store` Binding**: `Stage` uses `PostPresigner.PresignPost` only when `SupportsPresignPost()` returns `true` (forwarding cleanly from `(*storage.ScopedStore).SupportsPresignPost()`), falling back to `CacheControlPresigner.PresignPutWithCacheControl` (`QuarantineCacheControl = "private, no-store"`) and then `PresignPutWithLength` on `false`, non-capable stores, or `ErrUnsupportedOperation`.
- **Fail-Closed AV Scanning & Legal Hold**: `ScanWorker` enforces `rec.SizeBytes` and optional `ObjectStatter.StatSize` pre-checks plus a strict non-truncating byte ceiling (`MaxScanBytes`), drains any unread tail and verifies SHA-256 against `rec.SHA256` before marking `StatusClean`, keeps records in `StatusScanning` on `ErrScannerUnavailable`/`ErrSizeExceeded`/`ErrHashMismatch`/cancellation, and quarantines (`StatusQuarantined`) + deletes (or relocates under non-public `QuarantinePrefix` via `CacheControlObjectStore.PromoteWithCacheControl` with `"private, no-store"`, cleaning up uncommitted objects on error/panic and joining source-delete errors) on malware detection (`ErrMalwareDetected`). `GCWorker` transitions records to `StatusDeleted` atomically before deleting both staging and final storage objects, and treats any `LegalHoldChecker` error as held (`ErrLegalHoldActive`), skipping deletion fail-closed.
- **Sentinel Errors**: `ErrInvalidConfig`, `ErrInvalidFilename`, `ErrInvalidMIME`, `ErrSizeExceeded`, `ErrNotFound`, `ErrInvalidState`, `ErrHashMismatch`, `ErrLegalHoldActive`, `ErrMalwareDetected`, `ErrScannerUnavailable`, `ErrUnsupportedOperation`.
- **Isolation Invariant**: Depends only on `github.com/abeta-dev/go-libs/fileguard` and Go stdlib (zero sibling `go-app-kit` imports, zero `pgx`/`gin`/`go-fintech-india`, `100.0%` statement coverage).
