# `upload`

Generic, multi-consumer staged secure upload pipeline combining `github.com/abeta-dev/go-libs/fileguard` deep content verification, R2-safe presigned POST/PUT staging, optional metadata stripping, TOCTOU-safe atomic object promotion, pluggable antivirus scanning (`ScanWorker`), and fail-closed legal-hold-aware garbage collection (`GCWorker`).

---

## When to Use

- **Two-Phase Staged Uploads (`Pipeline.Stage` / `Pipeline.Complete`)**: Issue short-lived presigned upload slots under an isolated non-public staging prefix (`private/staging`, rejecting `public/` prefixes and MIME-vs-extension spoofing), verify pre-read `ObjectStatter` size bounds and bounded payload bytes with `go-libs/fileguard` (magic bytes, MIME allowlist, SVG/HTML/polyglot rejection, ZIP/OOXML zip-bomb/macro/ZipSlip checks), enforce fail-closed `OwnerID`/`TenantID` binding and optional client SHA-256 digests, strip embedded metadata via `MetadataStripper`, and promote atomically to an immutable final prefix (`private/uploads`) with CAS-race-safe and panic-safe cleanup.
- **S3/MinIO POST + Cloudflare R2 `private, no-store` PUT Fallback**: `Stage` automatically chooses policy-constrained `PresignPost` when the `ObjectStore` implements `PostPresigner` and reports `SupportsPresignPost() == true`, falling back seamlessly to `CacheControlPresigner.PresignPutWithCacheControl` (`QuarantineCacheControl = "private, no-store"`) and Content-Length-bound `PresignPutWithLength` on Cloudflare R2 or when unsupported.
- **Fail-Closed Antivirus Scanning (`ScanWorker.ProcessScan`)**: Streams promoted objects in `StatusScanning` through any `AVScanner` (adapting cleanly to `github.com/abeta-dev/go-app-kit/avscan.Scanner` via `AVScannerFunc`) with pre-read size checks, strict `MaxScanBytes` bounds, tail-drained SHA-256 verification against `rec.SHA256`, transitioning clean files to `StatusClean`, quarantining/deleting infected files (`StatusQuarantined`, optional non-public `QuarantinePrefix` forensic relocation with `Cache-Control: private, no-store` via `CacheControlObjectStore`), and keeping records in `StatusScanning` on transient scanner outages (`ErrScannerUnavailable`).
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

### Wiring `*storage.ScopedStore` in Your Application Layer

Because `upload` is a Depth-0 leaf package (zero sibling `go-app-kit` imports), adapt `*storage.ScopedStore` in your service composition package:

```go
type scopedObjectStore struct{ s *storage.ScopedStore }

func mapStorageErr(err error) error {
	switch {
	case errors.Is(err, storage.ErrObjectNotFound):
		return upload.ErrNotFound
	case errors.Is(err, storage.ErrObjectTooLarge):
		return upload.ErrSizeExceeded
	case errors.Is(err, storage.ErrChecksumMismatch):
		return upload.ErrHashMismatch
	case errors.Is(err, storage.ErrUnsupportedOperation):
		return upload.ErrUnsupportedOperation
	default:
		return err
	}
}

func (a scopedObjectStore) Put(ctx context.Context, key, contentType string, body io.Reader) error {
	_, err := a.s.Put(ctx, storage.PutInput{Key: key, ContentType: contentType, Body: body})
	return mapStorageErr(err)
}
func (a scopedObjectStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	rc, _, err := a.s.Get(ctx, key)
	return rc, mapStorageErr(err)
}
func (a scopedObjectStore) StatSize(ctx context.Context, key string) (int64, error) {
	meta, err := a.s.Head(ctx, key)
	return meta.SizeBytes, mapStorageErr(err)
}
func (a scopedObjectStore) Delete(ctx context.Context, key string) error {
	return mapStorageErr(a.s.Delete(ctx, key))
}
func (a scopedObjectStore) Promote(ctx context.Context, srcKey, dstKey, expectedSHA256 string) error {
	_, err := a.s.Promote(ctx, srcKey, dstKey, expectedSHA256)
	return mapStorageErr(err)
}
func (a scopedObjectStore) SupportsPresignPost() bool { return a.s.SupportsPresignPost() }
func (a scopedObjectStore) PresignPost(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (upload.PresignedPost, error) {
	p, err := a.s.PresignPost(ctx, key, contentType, minBytes, maxBytes, ttl)
	return upload.PresignedPost{URL: p.URL, Fields: p.FormData, ExpiresAt: p.ExpiresAt}, mapStorageErr(err)
}
func (a scopedObjectStore) PresignPutWithCacheControl(ctx context.Context, key, contentType string, contentLength int64, cacheControl string, ttl time.Duration) (upload.PresignedPut, error) {
	r, err := a.s.PresignPutWithOptions(ctx, key, ttl, storage.PresignPutOptions{
		ContentType: contentType, ContentLength: contentLength, CacheControl: cacheControl,
	})
	return upload.PresignedPut{URL: r.URL, Headers: r.Headers, ExpiresAt: r.ExpiresAt}, mapStorageErr(err)
}
func (a scopedObjectStore) PresignPutWithLength(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (upload.PresignedPut, error) {
	r, err := a.s.PresignPutWithLength(ctx, key, contentType, contentLength, ttl)
	return upload.PresignedPut{URL: r.URL, Headers: r.Headers, ExpiresAt: r.ExpiresAt}, mapStorageErr(err)
}
```
