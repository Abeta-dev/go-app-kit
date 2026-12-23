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
- **Dual-Scope Public/Private Isolation (`NewScopedStore`, `ScopePublic`, `ScopePrivate`)**: Enforces strict prefix routing (`public/` -> `publicStore`, `private/` -> `privateStore`, configurable via `WithPublicPrefix`/`WithPrivatePrefix`), failing closed with `ErrNilStore` on nil or uninitialized `*ScopedStore` receivers across every operation (`SupportsPresignPost()` returns `false`), and rejecting unscoped keys and private `PublicURL` requests with `ErrScopeViolation`.
- **Checksum-Verified Staged Promotion, Temp-File Spooling & Zero-RAM `Copier`/`CrossBucketCopier` (`ScopedStore.Promote`, `Copier`, `OptionCopier`, `CrossBucketCopier`, `VerifiedSHA256Store`, `DefaultCacheControlProvider`, `CopyOptions`, `CacheControl`)**: Validates source/destination keys and printable US-ASCII (`<= 1024` bytes) `CacheControl` directives (`ErrInvalidCacheControl`). When source and destination share a backing store implementing `Copier` (`MemoryStore`, `LocalStore`, using `OptionCopier.CopyWithOptions` for cross-scope `Cache-Control` rewrites) OR when `dstStore` implements `CrossBucketCopier` (`CanCopyFrom(srcStore) == true`, such as distinct-bucket `storage/s3` stores sharing one client), `Promote` enforces `MaxObjectBytes()` (falling back on negative `SizeBytes`), trusts `Head().SHA256Hex` for `expectedSHA256` ONLY when both stores implement `VerifiedSHA256Store` (`MemoryStore`, `LocalStore`, never mutable S3 `x-amz-meta-sha256`), executes a zero-RAM server-side copy, re-verifies the destination digest (propagating cleanup `Delete` failures via `errors.Join`), and deletes the staging key; otherwise it fails fast on honest `SizeBytes > maxBytes` and streams through a `4 MiB` in-memory threshold spilling larger objects to an owner-only `0600` temp file via `os.CreateTemp` (released immediately after `Put` via `sync.Once` cleanup) while computing SHA-256 on the fly via `io.TeeReader` (`ErrObjectTooLarge`, `ErrChecksumMismatch`). Across scopes (`public/` <-> `private/`), unset destination defaults never inherit source headers: `public -> private` defaults to `"private, no-store"` and `private -> public` clears source `Cache-Control`.
- **Scoped Capability Forwarding (`ScopedStore.PresignGetWithOptions`, `PresignPutWithLength`, `PresignPutWithOptions`, `SupportsPresignPost`, `PresignPost`, `OptionPresignGetter`, `LengthPresignPutter`, `OptionPresignPutter`, `PostPresigner`, `PresignedRequest`, `PresignPutOptions`, `PresignedPost`, `ErrUnsupportedOperation`)**: Reports POST policy capability via `SupportsPresignPost()` (checking backing-store `SupportsPresignPost() bool` hooks before verifying `PostPresigner` support, failing closed on R2 or unsupported stores) and routes option-configured presigned GET/PUT and policy-constrained POST calls to the matching public/private backing store (enforcing `ttl > 0` and `CacheControl` validation fail-closed, returning `ErrUnsupportedOperation` when the backing store lacks the capability). `MemoryStore` and `LocalStore` implement `OptionPresignGetter`.
- **Attachment-Safe RFC 5987 Constant-Time HMAC-SHA256 Presigned URLs (`PresignGet`, `PresignPut`, `PresignGetWithOptions`, `VerifyPresignedURL`)**: Fails closed with `ErrEmptySigningSecret` until configured via `WithSigningSecret`/`WithLocalSigningSecret`, percent-encodes key path segments, formats RFC 5987 `Content-Disposition` headers via `go-libs/httputil.FormatContentDisposition` (ASCII fallback + `filename*=UTF-8''...` for non-ASCII while stripping control characters, Unicode bidi overrides, `U+2028`/`U+2029`, quotes, semicolons, and traversal paths), signs HTTP method, object key, content type, Unix expiration timestamp, and `response-content-disposition` / `response-content-type` overrides, and verifies signatures with `hmac.Equal` (returning explicit `ErrInvalidSignature` on tampering or malformed signatures) while rejecting encoded slash/traversal smuggling, malformed queries, control/BiDi characters, and duplicate signed query parameters.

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

## 4. Reusable Contract Suite (`storage/storagetest`) & Optional S3 Submodule (`storage/s3`)

- **Zero-Dependency Contract Suite (`github.com/abeta-dev/go-app-kit/storage/storagetest`)**: Call `storagetest.RunStoreSuite(t, newStore)` to verify `Put`/`Get`/`Head`/`Delete`, metadata defensive cloning, special-character keys, `MaxObjectBytes()` / `ErrObjectTooLarge`, presigning, and optional `storage.Copier` semantics on any custom `storage.Store` without pulling third-party SDKs.
- **Optional S3 / Cloudflare R2 / MinIO Submodule (`github.com/abeta-dev/go-app-kit/storage/s3`)**: See [`skills/go-app-kit-storage-s3/SKILL.md`](../go-app-kit-storage-s3/SKILL.md) for the separate `minio-go/v7` module (`NewClient` with fail-closed `InsecureHTTP: false` default, `sanitizeUserMetadata` blocking `x-amz-*`/`sha256`, `CacheControl` on `PutWithOptions`/`CopyWithOptions`/`CopyFrom`, `CrossBucketCopier` zero-RAM promotion, opt-in 1-RPC `WithIdempotentDelete`, streaming/temp-file-spill `Put`, browser-safe `PresignPutWithOptions`/`PresignPutWithLength`, `PresignPost` for AWS S3/MinIO — use `PresignPutWithOptions`/`PresignPutWithLength` on Cloudflare R2, and `TenantPrefix`-aware `NewScopedStore`).
