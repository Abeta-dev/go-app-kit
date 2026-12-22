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

- **Two-Phase Prefix Isolation & TOCTOU Protection**: `NewPipeline` rejects overlapping `StagingPrefix` and `FinalPrefix`. `Complete` reads staged bytes up to `MaxSizeBytes+1`, validates magic bytes/active markup/archives via `go-libs/fileguard`, verifies `ExpectedSHA256` in constant time, optionally runs `MetadataStripper` and re-verifies the stripped payload, promotes via `ObjectStore.Promote(ctx, stagingKey, finalKey, stagedHash)` (or `Put` when stripped), cleans up promoted keys on `Store.Transition` failure under `context.WithoutCancel`, and deletes staging remnants.
- **R2-Safe Presign Fallback**: `Stage` uses `PostPresigner.PresignPost` only when `SupportsPresignPost()` returns `true` and falls back automatically to `PresignPutWithLength` on `false`, non-`PostPresigner` stores, or `ErrUnsupportedOperation`.
- **Fail-Closed AV Scanning & Legal Hold**: `ScanWorker` enforces a strict non-truncating byte ceiling (`MaxScanBytes`), keeps records in `StatusScanning` on `ErrScannerUnavailable`/`ErrSizeExceeded`/cancellation, and quarantines (`StatusQuarantined`) + deletes (or relocates under `QuarantinePrefix`) on malware detection (`ErrMalwareDetected`). `GCWorker` transitions records to `StatusDeleted` atomically before deleting storage objects to prevent `Complete`/GC races, and treats any `LegalHoldChecker` error as held (`ErrLegalHoldActive`), skipping deletion fail-closed.
- **Sentinel Errors**: `ErrInvalidConfig`, `ErrInvalidFilename`, `ErrInvalidMIME`, `ErrSizeExceeded`, `ErrNotFound`, `ErrInvalidState`, `ErrHashMismatch`, `ErrLegalHoldActive`, `ErrMalwareDetected`, `ErrScannerUnavailable`, `ErrUnsupportedOperation`.
- **Isolation Invariant**: Depends only on `github.com/abeta-dev/go-libs/fileguard` and Go stdlib (zero sibling `go-app-kit` imports, zero `pgx`/`gin`/`go-fintech-india`, `100.0%` statement coverage).
