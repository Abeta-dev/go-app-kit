// SPDX-License-Identifier: MIT

// Package upload provides a generic, multi-consumer staged secure upload
// pipeline with deep content verification, antivirus scanning, and
// legal-hold-aware garbage collection.
//
// Built atop github.com/abeta-dev/go-libs/fileguard and pure Go standard
// library ports (zero sibling go-app-kit imports, zero database or web
// framework coupling), upload models the complete object ingestion lifecycle:
//
//	pending ──(Complete)──▶ scanning ──(ScanWorker clean)──▶ clean
//	   │                       │                               │
//	   ├─(verify reject)──▶ rejected       (infected)──▶ quarantined
//	   │                       │                               │
//	   └───────────────(GCWorker / Delete, legal-hold checked)─┴──▶ deleted
//
// Security and reliability invariants:
//   - Two-phase staging: uploads always land under an isolated non-public
//     staging prefix (never under public/, with optional Cache-Control: private,
//     no-store binding) and are promoted to an immutable final prefix unreachable
//     by the client's staging presigned URL, using TOCTOU-safe SHA-256 verification.
//   - R2-safe presigning: Stage selects PresignPost when the storage backend
//     supports policy-constrained POST forms, falling back automatically to
//     Content-Length-bound PresignPutWithCacheControl / PresignPutWithLength for
//     backends such as Cloudflare R2.
//   - Deep content verification: Complete enforces pre-read ObjectStatter bounds
//     when available, rejects filename/MIME spoofing, inspects bounded staged
//     bytes through go-libs/fileguard (magic bytes, MIME allowlist, polyglot/SVG/
//     HTML blocking, and archive zip-bomb/macro/ZipSlip protection), and enforces
//     fail-closed owner/tenant binding before promotion.
//   - Fail-closed scanning & legal hold: ScanWorker verifies scanned stream
//     SHA-256 digests and full-stream byte bounds before marking StatusClean,
//     relocates infected files with QuarantineCacheControl ("private, no-store")
//     cleaning up uncommitted objects on error or panic, and GCWorker treats any
//     LegalHoldChecker error as held, skipping deletion fail-closed.
package upload
