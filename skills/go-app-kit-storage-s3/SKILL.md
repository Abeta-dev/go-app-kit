---
name: go-app-kit-storage-s3
description: "Wire S3-compatible object storage (AWS S3, Cloudflare R2, MinIO) via the optional github.com/abeta-dev/go-app-kit/storage/s3 submodule (minio-go/v7) with fail-closed HTTPS defaults, ACL/SHA-256 metadata sanitization, streaming/temp-file-spilling Put, SigV4 Content-Length-bound presigned PUT/POST/GET, and dual-bucket tenant-prefixed ScopedStore wiring."
---

# `go-app-kit/storage/s3` — S3 / Cloudflare R2 / MinIO Adapter Subskill

`github.com/abeta-dev/go-app-kit/storage/s3` is a **separate Go module** (own `go.mod`, `github.com/minio/minio-go/v7`). The root `go-app-kit` module must never import or require `minio-go`; `scripts/check_submodules.sh` enforces this.

## 1. Security & Reliability Guarantees

- **Fail-Closed TLS & Strict Endpoint Validation (`NewClient`, `ClientConfig`)**: `InsecureHTTP` defaults to `false` (HTTPS ON). Set `InsecureHTTP: true` only for local loopback/dev endpoints. `Endpoint` must be a valid `host` or `host:port` (schemes, paths, query/fragment, userinfo, whitespace, control/BiDi runes, and invalid ports return `ErrInvalidEndpoint`). Always set `Region` explicitly (`"auto"` for Cloudflare R2, `"us-east-1"` etc. for AWS S3/MinIO) to avoid hidden `GetBucketLocation` RPCs under least-privilege IAM and offline presigning.
- **Metadata & Header Injection Defense (`ErrInvalidMetadata`)**: `Store.Put` sanitizes caller `in.Metadata` before calling `PutObject`, rejecting invalid RFC 7230 token keys, control/BiDi runes in values, `x-amz-*` / `x-minio-*` headers (blocking `x-amz-acl: public-read` / `x-amz-grant-*` ACL escalation), standard HTTP headers (`Content-Type`, `Content-Disposition`, `Authorization`, etc.), reserved `sha256` keys (blocking digest poisoning), and case-insensitive duplicate keys. Returned `ObjectMeta.Metadata` is lowercase-normalized and excludes internal `sha256`, matching `Head`/`Get`.
- **Bounded Streaming & Temp-File Spill (`Store.Put`)**: Fast-paths `io.ReadSeeker` inputs with zero heap buffering (`io.Copy` + rewind) and spills non-seekable streams exceeding `4 MiB` transparently to an owner-only `0600` temp file with guaranteed cleanup on both success and error.
- **Exact S3 Error Mapping**: Only `NoSuchKey`, `NotFound`, `NoSuchObject`, or bare HTTP `404` (`Code == ""`) map to `storage.ErrObjectNotFound`. Infrastructure errors such as `NoSuchBucket`, `NoSuchUpload`, and `NoSuchVersion` are never masked as `ErrObjectNotFound`.
- **SigV4 Presigning & Cloudflare R2 Compatibility**:
  - `PresignPutWithLength` binds both `Content-Type` and exact `Content-Length` in SigV4 `X-Amz-SignedHeaders` (works on AWS S3, Cloudflare R2, and MinIO). Note that `PresignPut` also signs `Content-Type`, so uploaders must send the matching `Content-Type` header.
  - `PresignPost` checks and returns errors from all five `minio.PostPolicy` constraint setters (`SetBucket`, `SetKey`, `SetContentType`, `SetContentLengthRange`, `SetExpires`). **Cloudflare R2 does NOT support S3 Presigned POST (`PresignPost`) — always use `PresignPutWithLength` on Cloudflare R2.**
  - `minio-go` signs SigV4 `X-Amz-Date` using wall-clock `time.Now().UTC()`; leave `WithClock` unset in production so `ExpiresAt` and POST policy expirations stay aligned.
  - `PresignGetWithOptions` sanitizes `response-content-disposition` and `response-content-type` query overrides against ASCII/C1 control and Unicode BiDi runes.
- **Scoped Dual-Bucket / Tenant Routing (`NewScopedStore`)**: When both `PublicBaseURL` and `TenantPrefix` are set, `NewScopedStore` appends the normalized, path-escaped `TenantPrefix` to `PublicBaseURL` so `PublicURL` matches the stored S3 key. `*Store.MaxObjectBytes()` implements `storage`'s capability interface so `ScopedStore.Promote` honors `ScopedConfig.MaxObjectBytes` on `go-app-kit >= v0.17.0` (64 MiB fallback when linked against `v0.15.1`).
- **Operational Semantics**: `Delete` performs 2 RTTs (`StatObject` + `RemoveObject`) so missing keys return `storage.ErrObjectNotFound`. `Copy` uses S3's single-request `CopyObject` (5 GiB single-object limit).

## 2. Verification & Reusable Contract Suite

- Run the zero-dependency `github.com/abeta-dev/go-app-kit/storage/storagetest.RunStoreSuite` in root `go-app-kit` against any `storage.Store` / `storage.Copier` implementation without pulling `minio-go/v7`.
- Verify the `storage/s3` submodule offline (**100.0%** statement coverage + `golangci-lint` + `-race`):

```bash
cd storage/s3 && go test -race -count=1 -cover ./...
./scripts/check_submodules.sh
```
