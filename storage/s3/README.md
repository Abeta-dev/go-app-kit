# `storage/s3`

> Optional adapter submodule (own `go.mod`): `github.com/abeta-dev/go-app-kit/storage/s3`, built on `github.com/minio/minio-go/v7`. The root `go-app-kit` module never imports or requires the S3 SDK.

S3-compatible object storage adapter for **AWS S3**, **Cloudflare R2**, and **MinIO**:

| Capability | Symbol | Notes |
| :--- | :--- | :--- |
| `storage.Store` + `storage.Copier` | `Store`, `NewStore` | `Put`/`Get`/`Head`/`Delete`/`Copy` with SHA-256 metadata (`x-amz-meta-sha256`), `MaxObjectBytes` bounding, `NoSuchKey`/`404` -> `storage.ErrObjectNotFound`, and server-side `CopyObject`. |
| Client helper | `NewClient`, `ClientConfig` | SigV4 static-credential helper for AWS S3, Cloudflare R2, and MinIO. Callers using IAM/IRSA pass a prebuilt `*minio.Client` to `NewStore`. |
| Length-bound presigned PUT | `PresignPutWithLength`, `PresignedRequest` | Uses `PresignHeader` to bind both `Content-Type` and exact `Content-Length` inside SigV4 `X-Amz-SignedHeaders` (TTL `1s..7d`). |
| Policy-constrained POST | `PresignPost`, `PresignedPost` | Generates a SigV4 POST policy binding exact `key`, exact `Content-Type`, expiration, and `[minBytes, maxBytes]` `content-length-range`. |
| Attachment-safe presigned GET | `PresignGetWithOptions` | Reuses `storage.PresignOptions` to emit sanitized `response-content-disposition` and `response-content-type` query overrides. |
| Dual-bucket / tenant routing | `NewScopedStore`, `ScopedConfig` | Wires `storage.NewScopedStore` with public/private buckets and optional `TenantPrefix`. Reuses a single `*Store` when both buckets match so `Promote` hits zero-RAM `CopyObject`. |
| Reusable contract suite | `contracttest.RunStoreSuite` | Verifies any `storage.Store` (and optional `storage.Copier`) against core `go-app-kit/storage` invariants. |

## Install

```bash
go get github.com/abeta-dev/go-app-kit/storage/s3
```

The submodule is versioned and tagged independently using Go's nested-module tag convention (`storage/s3/vX.Y.Z`) and requires a published `go-app-kit` root release.

## Wiring Example

```go
import (
	"context"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
	s3store "github.com/abeta-dev/go-app-kit/storage/s3"
	"github.com/minio/minio-go/v7"
)

func wire(ctx context.Context, endpoint, accessKey, secretKey string) (*s3store.Store, error) {
	client, err := s3store.NewClient(s3store.ClientConfig{
		Endpoint:        endpoint, // e.g. s3.amazonaws.com, <account>.r2.cloudflarestorage.com, or minio:9000
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		Region:          "auto",
		UseSSL:          true,
		BucketLookup:    minio.BucketLookupPath,
	})
	if err != nil {
		return nil, err
	}
	return s3store.NewStore(client, "app-artifacts", s3store.WithKeyPrefix("tenants/acme/"))
}
```

## Testing

Unit tests run completely offline via an in-memory `httptest.Server` S3 mock (driving real `*minio.Client` SigV4 requests) plus scripted `objectAPI` fakes for error paths:

```bash
go test -race -cover ./...
```

`scripts/check_submodules.sh` enforces root isolation (`go.mod`/`go.sum` free of `minio-go`), `go mod verify`, `gofmt`, `go vet`, `-race`, and `100.0%` unit coverage.
