# `storage/s3`

> Optional adapter submodule (own `go.mod`): `github.com/abeta-dev/go-app-kit/storage/s3`, built on `github.com/minio/minio-go/v7`. The root `go-app-kit` module never imports or requires the S3 SDK.

S3-compatible object storage adapter for **AWS S3**, **Cloudflare R2**, and **MinIO**:

| Capability | Symbol | Notes |
| :--- | :--- | :--- |
| `storage.Store` + `storage.Copier` + `storage.OptionCopier` + `storage.CrossBucketCopier` + `storage.DefaultCacheControlProvider` + `storage.OptionPresignGetter` + `storage.LengthPresignPutter` + `storage.OptionPresignPutter` + `storage.PostPresigner` | `Store`, `NewStore`, `(*Store).MaxObjectBytes`, `(*Store).DefaultCacheControl`, `WithDefaultCacheControl`, `WithIdempotentDelete`, `WithPresignURLRewriter`, `PutWithOptions`, `CopyWithOptions`, `CopyFrom` | Streaming `Put` / `PutWithOptions` with printable US-ASCII `CacheControl` (unified `ErrInvalidCacheControl = storage.ErrInvalidCacheControl`, `<= 1024` bytes), zero-buffer fast path for `io.ReadSeeker`, `4 MiB` memory threshold before `0600` temp-file spill for non-seekable streams, `sanitizeUserMetadata` and `extractMetadata` blocking `x-amz-*`/`x-minio-*`/standard HTTP headers (`content-disposition`, `content-encoding`, `content-type`, `cache-control`, etc.)/reserved `sha256`/unsafe header runes on both `Put` and server-side `CopyObject` (`ErrInvalidMetadata`), never writing or trusting mutable `x-amz-meta-sha256` (surfacing only server-verified single-part `x-amz-checksum-sha256` on `Head`/`Get`), `NoSuchKey`/`NotFound`/`NoSuchObject` -> `storage.ErrObjectNotFound` (never masking `NoSuchBucket`), `Delete` (2 RTTs by default for `ErrObjectNotFound`, or 1-RPC idempotent `RemoveObject` via `WithIdempotentDelete(true)` suppressing `NoSuchKey`/404 while propagating `NoSuchBucket`/403/5xx), and same-bucket (`CopyOptions = storage.CopyOptions`) or cross-bucket server-side `CopyObject` skipping `StatObject` whenever `ReplaceMetadata && ContentType != ""` while isolating cross-store `Cache-Control` and preserving `ContentType` and filtered safe user metadata on merge branches (5 GiB S3 single-request cap). Does not implement `storage.VerifiedSHA256Store` so `Promote` with `expectedSHA256 != ""` always stream-hashes payload bytes rather than trusting spoofable `x-amz-meta-sha256`. |
| Client, R2 & dev/bootstrap helpers | `NewClient`, `ClientConfig`, `IsR2Endpoint`, `(*Store).SupportsPresignPost`, `(*Store).Ping`, `(*Store).EnsureBucket`, `ErrBucketNotFound`, `WithPresignURLRewriter` | SigV4 static-credential helper with **fail-closed TLS by default** (`InsecureHTTP: false`), strict `host[:port]` endpoint validation (`ErrInvalidEndpoint`), explicit `Region` configuration, Cloudflare R2 endpoint detection (`IsR2Endpoint` / `SupportsPresignPost`), bucket health & idempotent bootstrap (`Ping`, `EnsureBucket`), and reverse-proxy presigned URL rewriting (`WithPresignURLRewriter`, failing closed with `storage.ErrInvalidBaseURL` on malformed/unsafe URLs). Callers using IAM/IRSA pass a prebuilt `*minio.Client` to `NewStore`. |
| Browser-safe & length-bound presigned PUT | `PresignPutWithOptions`, `PresignPutOptions` (`= storage.PresignPutOptions`), `PresignPutWithLength`, `PresignedRequest` (`= storage.PresignedRequest`) | Satisfies `storage.LengthPresignPutter` and `storage.OptionPresignPutter` directly. Uses `PresignHeader` to bind `Content-Type`, optional `Cache-Control`, and exact `Content-Length` inside SigV4 `X-Amz-SignedHeaders` (TTL `1s..7d`) with optional `WithPresignURLRewriter`. Set `PresignPutOptions{OmitContentLengthHeader: true}` for browser `fetch()` uploaders so `"Content-Length"` stays signed in SigV4 while omitted from the returned `Headers` map. Supported on AWS S3, Cloudflare R2, and MinIO. Note: `PresignPut` also signs `Content-Type`, so uploaders must send the exact same `Content-Type` header. |
| Policy-constrained POST | `PresignPost`, `PresignedPost` (`= storage.PresignedPost`) | Satisfies `storage.PostPresigner` directly. Generates a SigV4 POST policy (checking all policy setter errors, honoring `WithPresignURLRewriter`) binding exact `key`, exact `Content-Type`, expiration, and `[minBytes, maxBytes]` `content-length-range`. **Cloudflare R2 does NOT support S3 Presigned POST (`SupportsPresignPost() == false`, and `PresignPost` fails closed with `storage.ErrUnsupportedOperation`) — use `PresignPutWithOptions` / `PresignPutWithLength` on R2.** |
| Attachment-safe RFC 5987 presigned GET | `PresignGetWithOptions` | Reuses `storage.PresignOptions` and `go-libs/httputil.FormatContentDisposition` to emit RFC 5987 `response-content-disposition` (ASCII fallback + `filename*=UTF-8''...` for non-ASCII) and sanitized `response-content-type` query overrides (stripping ASCII/C1 control, Unicode BiDi, and `U+2028`/`U+2029` runes). |
| Dual-bucket / tenant routing | `NewScopedStore`, `ScopedConfig` | Wires `storage.NewScopedStore` with public/private buckets, upfront-validated `PublicCacheControl` / `PrivateCacheControl` (defaulting unset `PrivateCacheControl` to `"private, no-store"`), `IdempotentDelete`, optional `PresignURLRewriter`, and optional `TenantPrefix` (automatically appending escaped `TenantPrefix` to `PublicBaseURL` so `PublicURL` matches stored S3 keys). Shares one S3 client across both buckets and implements `storage.CrossBucketCopier`, `MaxObjectBytes()`, `DefaultCacheControl()`, and `storage.ScopedStore` presign forwarding (`PresignGetWithOptions`, `PresignPutWithLength`, `PresignPutWithOptions`, `PresignPost`) so `Promote` executes zero-RAM server-side `CopyObject` when `expectedSHA256 == ""` (never inheriting source `Cache-Control` across scopes) and applies destination defaults cleanly on streaming SHA-256 verification fallbacks. |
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
- **`Delete` & `Copy` Semantics**: `Delete` issues `StatObject` before `RemoveObject` (2 RTTs) by default so missing keys return `storage.ErrObjectNotFound`; opt into single-RPC idempotent deletion via `WithIdempotentDelete(true)` (or `ScopedConfig.IdempotentDelete`). `Copy`, `CopyWithOptions`, `CopyFrom`, and `CopyFromStore` use S3's single-request `CopyObject`, which is capped at 5 GiB per object.

## Testing

Unit tests run completely offline via an in-memory `httptest.Server` S3 mock (driving real `*minio.Client` SigV4 single-PUT, multipart upload, copy, and error paths) plus scripted `objectAPI` fakes:

```bash
go test -race -count=1 -cover ./...
```

`scripts/check_submodules.sh` enforces root isolation (`go.mod`/`go.sum` free of `minio-go`), `go mod verify`, `gofmt`, `go vet`, `golangci-lint`, `-race`, and **100.0%** offline unit coverage.
