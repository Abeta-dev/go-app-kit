# `storage/s3`

> Optional adapter submodule (own `go.mod`): `github.com/abeta-dev/go-app-kit/storage/s3`, built on `github.com/minio/minio-go/v7`. The root `go-app-kit` module never imports or requires the S3 SDK.

S3-compatible object storage adapter for **AWS S3**, **Cloudflare R2**, and **MinIO**:

| Capability | Symbol | Notes |
| :--- | :--- | :--- |
| `storage.Store` + `storage.Copier` | `Store`, `NewStore`, `(*Store).MaxObjectBytes` | Streaming `Put` (zero-buffer fast path for `io.ReadSeeker`; `4 MiB` memory threshold before `0600` temp-file spill for non-seekable streams), `sanitizeUserMetadata` blocking `x-amz-*`/`x-minio-*`/standard headers/reserved `sha256` (`ErrInvalidMetadata`), `NoSuchKey`/`NotFound`/`NoSuchObject` -> `storage.ErrObjectNotFound` (never masking `NoSuchBucket`), `Delete` (2 RTTs: `StatObject` + `RemoveObject`), and server-side `CopyObject` (5 GiB S3 single-request cap). |
| Client helper | `NewClient`, `ClientConfig` | SigV4 static-credential helper with **fail-closed TLS by default** (`InsecureHTTP: false`), strict `host[:port]` endpoint validation (`ErrInvalidEndpoint`), and explicit `Region` configuration. Callers using IAM/IRSA pass a prebuilt `*minio.Client` to `NewStore`. |
| Length-bound presigned PUT | `PresignPutWithLength`, `PresignedRequest` | Uses `PresignHeader` to bind both `Content-Type` and exact `Content-Length` inside SigV4 `X-Amz-SignedHeaders` (TTL `1s..7d`). Supported on AWS S3, Cloudflare R2, and MinIO. Note: `PresignPut` also signs `Content-Type`, so uploaders must send the exact same `Content-Type` header. |
| Policy-constrained POST | `PresignPost`, `PresignedPost` | Generates a SigV4 POST policy (checking all policy setter errors) binding exact `key`, exact `Content-Type`, expiration, and `[minBytes, maxBytes]` `content-length-range`. **Cloudflare R2 does NOT support S3 Presigned POST — use `PresignPutWithLength` on R2.** |
| Attachment-safe presigned GET | `PresignGetWithOptions` | Reuses `storage.PresignOptions` to emit sanitized `response-content-disposition` and `response-content-type` query overrides (stripping ASCII/C1 control and Unicode BiDi runes). |
| Dual-bucket / tenant routing | `NewScopedStore`, `ScopedConfig` | Wires `storage.NewScopedStore` with public/private buckets and optional `TenantPrefix` (automatically appending escaped `TenantPrefix` to `PublicBaseURL` so `PublicURL` matches stored S3 keys). Reuses one `*Store` when buckets match for zero-RAM `CopyObject`, and exposes `MaxObjectBytes()` so `Promote` enforces `ScopedConfig.MaxObjectBytes` on `go-app-kit >= v0.17.0` (falling back to 64 MiB when linked with `v0.15.1`). |
| Reusable contract suite | `storage/storagetest.RunStoreSuite` | Zero-dependency contract suite in the root `github.com/abeta-dev/go-app-kit/storage/storagetest` package verifying any `storage.Store` / `storage.Copier` without pulling `minio-go/v7`. |

## Install

```bash
go get github.com/abeta-dev/go-app-kit/storage/s3
```

The submodule is versioned and tagged independently using Go's nested-module tag convention (`storage/s3/vX.Y.Z`) and requires a published `go-app-kit` root release.

## Wiring Example

```go
import (
	"context"

	s3store "github.com/abeta-dev/go-app-kit/storage/s3"
	"github.com/minio/minio-go/v7"
)

func wire(ctx context.Context, endpoint, accessKey, secretKey string) (*s3store.Store, error) {
	// TLS (HTTPS) is ON by default (InsecureHTTP: false).
	// Always set Region explicitly ("auto" for Cloudflare R2, or e.g. "us-east-1" for AWS/MinIO)
	// to avoid hidden GetBucketLocation RPCs under least-privilege IAM or offline presigning.
	client, err := s3store.NewClient(s3store.ClientConfig{
		Endpoint:        endpoint, // host or host:port only (e.g. s3.amazonaws.com, <account>.r2.cloudflarestorage.com)
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		Region:          "auto",
		BucketLookup:    minio.BucketLookupPath,
	})
	if err != nil {
		return nil, err
	}
	return s3store.NewStore(client, "app-artifacts", s3store.WithKeyPrefix("tenants/abeta/"))
}
```

## Operational Notes

- **Explicit `Region`**: Always set `ClientConfig.Region` (`"auto"` on Cloudflare R2, `"us-east-1"` etc. on AWS S3/MinIO). Leaving `Region` empty causes `minio-go` to issue an implicit `GetBucketLocation` call that fails under least-privilege IAM policies, R2 tokens, and offline presigning.
- **Cloudflare R2 Presigning**: Cloudflare R2 does **not** support S3 Presigned POST (`PresignPost`). Use `PresignPutWithLength` on R2 to enforce exact `Content-Type` and `Content-Length` bounds.
- **Clock Parity**: `minio-go` always stamps SigV4 `X-Amz-Date` with wall-clock `time.Now().UTC()`. Leave `WithClock` unset in production so `ExpiresAt` and POST policy expirations match the SigV4 signing clock; use `WithClock` only in deterministic unit tests.
- **`Delete` & `Copy` Semantics**: `Delete` issues `StatObject` before `RemoveObject` (2 RTTs) so missing keys return `storage.ErrObjectNotFound`. `Copy` uses S3's single-request `CopyObject`, which is capped at 5 GiB per object.

## Testing

Unit tests run completely offline via an in-memory `httptest.Server` S3 mock (driving real `*minio.Client` SigV4 single-PUT, multipart upload, copy, and error paths) plus scripted `objectAPI` fakes:

```bash
go test -race -count=1 -cover ./...
```

`scripts/check_submodules.sh` enforces root isolation (`go.mod`/`go.sum` free of `minio-go`), `go mod verify`, `gofmt`, `go vet`, `golangci-lint`, `-race`, and **100.0%** offline unit coverage.
