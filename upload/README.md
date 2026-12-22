# `upload`

Generic, multi-consumer staged secure upload pipeline combining `github.com/abeta-dev/go-libs/fileguard` deep content verification, R2-safe presigned POST/PUT staging, optional metadata stripping, TOCTOU-safe atomic object promotion, pluggable antivirus scanning (`ScanWorker`), and fail-closed legal-hold-aware garbage collection (`GCWorker`).

---

## When to Use

- **Two-Phase Staged Uploads (`Pipeline.Stage` / `Pipeline.Complete`)**: Issue short-lived presigned upload slots under an isolated staging prefix (`private/staging`), verify bounded payload bytes with `go-libs/fileguard` (magic bytes, MIME allowlist, SVG/HTML/polyglot rejection, ZIP/OOXML zip-bomb/macro/ZipSlip checks) and optional client SHA-256 digests, strip embedded metadata via `MetadataStripper`, and promote atomically to an immutable final prefix (`private/uploads`) unreachable by the client's staging URL.
- **S3/MinIO POST + Cloudflare R2 PUT Fallback**: `Stage` automatically chooses policy-constrained `PresignPost` when the `ObjectStore` implements `PostPresigner` and reports `SupportsPresignPost() == true`, falling back seamlessly to Content-Length-bound `PresignPutWithLength` on Cloudflare R2 or when `PresignPost` returns `ErrUnsupportedOperation`.
- **Fail-Closed Antivirus Scanning (`ScanWorker.ProcessScan`)**: Streams promoted objects in `StatusScanning` through any `AVScanner` (adapting cleanly to `github.com/abeta-dev/go-app-kit/avscan.Scanner` via `AVScannerFunc`) with strict `MaxScanBytes` bounds, transitioning clean files to `StatusClean`, quarantining/deleting infected files (`StatusQuarantined`, optional `QuarantinePrefix` forensic relocation), and keeping records in `StatusScanning` on transient scanner outages (`ErrScannerUnavailable`).
- **Fail-Closed Legal-Hold Garbage Collection (`GCWorker.RunOnce` / `GCWorker.Delete`)**: Sweeps expired `StatusPending` staging slots and orphaned/deleted/expired-retention records while consulting `LegalHoldChecker` fail-closed before every deletion (any hold or checker error skips deletion and surfaces `ErrLegalHoldActive`).
- **Leaf Isolation**: Depends only on `github.com/abeta-dev/go-libs/fileguard` and the Go standard library — zero sibling `go-app-kit` imports, zero `pgx`, zero `gin`, and zero `go-fintech-india`.

---

## Usage Example

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/abeta-dev/go-app-kit/avscan"
	"github.com/abeta-dev/go-app-kit/upload"
)

func main() {
	ctx := context.Background()
	store := upload.NewMemoryStore()

	// Wrap any storage.ScopedStore implementation into upload.ObjectStore in your app wiring layer,
	// and adapt avscan.Scanner into upload.AVScanner via upload.AVScannerFunc:
	clam := avscan.NewNoopScanner()
	scanner := upload.AVScannerFunc(func(ctx context.Context, r io.Reader) (upload.AVVerdict, error) {
		res, err := clam.Scan(ctx, r)
		if errors.Is(err, avscan.ErrInfected) {
			return upload.AVVerdict{Clean: false, Signature: res.Signature}, fmt.Errorf("%w: %w", upload.ErrMalwareDetected, err)
		}
		return upload.AVVerdict{Clean: res.Clean, Signature: res.Signature}, err
	})

	// Construct Pipeline, ScanWorker, and GCWorker using your ObjectStore adapter.
	_ = store
	_ = scanner
	_ = ctx
	_ = time.Minute
}
```
