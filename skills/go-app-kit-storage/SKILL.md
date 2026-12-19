---
name: go-app-kit-storage
description: "Store generated PDF tax invoices and streaming CSV export artifacts with SHA-256 content digests, key traversal validation, size limits, dual-scope public/private isolation (ScopedStore + checksum-verified Promote), and attachment-safe deterministic HMAC-SHA256 presigned GET/PUT URLs using github.com/abeta-dev/go-app-kit/storage. Use when building artifact archiving, dual-bucket routing, safe upload promotion, or document download links."
---

# `go-app-kit/storage` — Object Storage & Presigned URL Subskill

Use this skill when archiving compiled `pdf` documents, storing `export` CSV reports, or generating HMAC-SHA256 presigned download/upload links with `github.com/abeta-dev/go-app-kit/storage`.

## 1. Security & Memory Guarantees

- **Local Atomic Filesystem Store (`NewLocalStore`)**: Streams payloads and metadata sidecars into sibling temporary files with `0600` permissions (`WithFilePerm`) outside the store mutex, computes SHA-256 digests on the fly while enforcing `WithLocalMaxObjectBytes`, calls `fsync`, rejects symlink escapes across every path segment, and atomically commits both renames under lock with orphan rollback cleanup on failure.
- **Strict Key Traversal Guard (`ValidateKey`)**: Rejects empty keys, leading or trailing slashes, empty path segments (`//`), `.` or `..` path traversal segments, Windows backslashes, ASCII control characters (including null bytes and CRLF), and URL query/fragment delimiters (`?`, `#`) (`ErrInvalidKey`).
- **Bounded Memory Stream Reading (`WithMaxObjectBytes` / `WithLocalMaxObjectBytes`)**: Enforces size limits via `io.LimitReader(body, maxObjectBytes+1)` and returns `ErrObjectTooLarge` without unbounded heap allocations.
- **SHA-256 Content Digest & Defensive Cloning**: Computes `ObjectMeta.SHA256Hex` on `Put` and defensively clones `Metadata` maps on `Put`, `Get`, and `Head`.
- **Dual-Scope Public/Private Isolation (`NewScopedStore`, `ScopePublic`, `ScopePrivate`)**: Enforces strict prefix routing (`public/` -> `publicStore`, `private/` -> `privateStore`, configurable via `WithPublicPrefix`/`WithPrivatePrefix`), rejecting unscoped keys and private `PublicURL` requests with `ErrScopeViolation`.
- **Checksum-Verified Staged Promotion & Zero-RAM `Copier` (`ScopedStore.Promote`, `Copier`)**: Validates both source and destination keys. When source and destination share the same backing store implementing the optional `Copier` capability (`Copy(ctx, srcKey, dstKey) error`, implemented by `MemoryStore` and `LocalStore`) and `Head` provides `SHA256Hex`, `Promote` verifies the digest in constant time and executes a zero-RAM server-side copy before deleting the staging key; otherwise it falls back to a bounded `io.LimitReader` streaming copy (`ErrObjectTooLarge`) with constant-time digest verification (`ErrChecksumMismatch`).
- **Attachment-Safe Constant-Time HMAC-SHA256 Presigned URLs (`PresignGet`, `PresignPut`, `PresignGetWithOptions`, `VerifyPresignedURL`)**: Fails closed with `ErrEmptySigningSecret` until configured via `WithSigningSecret`/`WithLocalSigningSecret`, percent-encodes key path segments, strips control characters, Unicode bidi overrides, quotes, semicolons, and traversal paths from `Content-Disposition` filenames, signs HTTP method, object key, content type, Unix expiration timestamp, and `response-content-disposition` / `response-content-type` overrides, and verifies signatures with `hmac.Equal` (returning explicit `ErrInvalidSignature` on tampering or malformed signatures) while rejecting encoded slash/traversal smuggling, malformed queries, control characters, and duplicate signed query parameters.

---

## 2. Archiving PDF Invoices & Generating Presigned Download URLs

```go
import (
	"bytes"
	"context"
	"net/http"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
)

func ArchiveAndPresignInvoice(ctx context.Context, rootDir string, pdfBytes []byte) (storage.ObjectMeta, storage.PresignedURL, error) {
	// Use NewLocalStore for durable atomic 0600 local disk storage, or NewMemoryStore for in-memory tests.
	store, err := storage.NewLocalStore(
		rootDir,
		storage.WithLocalBaseURL("https://objects.enterprise.internal"),
		storage.WithLocalSigningSecret([]byte("replace-with-32-byte-signing-secret")),
		storage.WithLocalMaxObjectBytes(16*1024*1024), // 16 MiB
	)
	if err != nil {
		return storage.ObjectMeta{}, storage.PresignedURL{}, err
	}

	meta, err := store.Put(ctx, storage.PutInput{
		Key:         "invoices/2026/INV-2026-001.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(pdfBytes),
		Metadata:    map[string]string{"invoice_id": "INV-2026-001"},
	})
	if err != nil {
		return storage.ObjectMeta{}, storage.PresignedURL{}, err
	}

	presigned, err := store.PresignGet(ctx, meta.Key, 15*time.Minute)
	if err != nil {
		return storage.ObjectMeta{}, storage.PresignedURL{}, err
	}

	// Verify presigned URL authenticity and TTL
	if err := store.VerifyPresignedURL(presigned.URL, http.MethodGet, time.Now().UTC()); err != nil {
		return storage.ObjectMeta{}, storage.PresignedURL{}, err
	}
	return meta, presigned, nil
}
```

---

## 3. Dual-Scope Isolation, Checksum-Verified Promotion & Attachment-Safe Presigned Downloads

```go
scoped, err := storage.NewScopedStore(
	publicStore,
	privateStore,
	storage.WithPublicBaseURL("https://cdn.example.com"),
)
if err != nil {
	return err
}

// Promote a staged upload from private/ to public/ after verifying exact SHA-256 digest
info, err := scoped.Promote(ctx, "private/staging/report.pdf", "public/reports/report.pdf", expectedSHA256)
if err != nil {
	return err
}

// Generate attachment-safe presigned GET URL with signed Content-Disposition and Content-Type
downloadURL, err := storage.PresignGetWithOptions(
	"https://files.example.com",
	info.Key,
	15*time.Minute,
	signingSecret,
	storage.PresignOptions{
		Filename:    "quarterly-report.pdf",
		Attachment:  true,
		ContentType: "application/pdf",
	},
)
if err != nil {
	return err
}
if err := storage.VerifyPresignedURL("https://files.example.com", signingSecret, downloadURL, http.MethodGet, time.Now().UTC()); err != nil {
	return err
}
```

---

## 4. Optional S3 / Cloudflare R2 / MinIO Submodule (`storage/s3`)

For production AWS S3, Cloudflare R2, or MinIO buckets without pulling `minio-go/v7` into the root module, import the nested submodule `github.com/abeta-dev/go-app-kit/storage/s3`:
- `s3.NewClient(s3.ClientConfig{...})` / `s3.NewStore(client, bucket, s3.WithKeyPrefix("tenants/acme/"))` implements `storage.Store` and `storage.Copier` (server-side `CopyObject` + `x-amz-meta-sha256`).
- `PresignPutWithLength` binds `Content-Type` and exact `Content-Length` in SigV4 `X-Amz-SignedHeaders`; `PresignPost` enforces `content-length-range`, exact `key`, and `Content-Type`; `PresignGetWithOptions` sets sanitized `response-content-disposition` and `response-content-type`.
- `s3.NewScopedStore(client, s3.ScopedConfig{...})` wires dual-bucket (or shared-bucket zero-RAM `CopyObject`) `storage.ScopedStore` routing with optional `TenantPrefix`.
- `contracttest.RunStoreSuite` verifies any `storage.Store` (and optional `storage.Copier`).
