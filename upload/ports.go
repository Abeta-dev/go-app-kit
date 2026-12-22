// SPDX-License-Identifier: MIT

package upload

import (
	"context"
	"fmt"
	"io"
	"time"
)

// Store persists upload lifecycle records with atomic compare-and-swap transitions.
type Store interface {
	// Create persists a newly staged upload record.
	Create(ctx context.Context, record Record) error
	// Get retrieves an upload record by ID, returning ErrNotFound when absent.
	Get(ctx context.Context, id string) (Record, error)
	// Transition atomically verifies that record id is currently in status from
	// and that CanTransition(from, to) is true, applies patch, and transitions it to to.
	// Returns ErrNotFound when absent or ErrInvalidState on mismatch.
	Transition(ctx context.Context, id string, from, to Status, patch TransitionPatch) (Record, error)
	// ListExpired returns up to limit StatusPending records whose ExpiresAt <= before.
	ListExpired(ctx context.Context, before time.Time, limit int) ([]Record, error)
	// ListOrphaned returns up to limit non-pending records eligible for GC cleanup
	// (StatusDeleted, StatusRejected, or StatusQuarantined with UpdatedAt <= before,
	// or StatusClean with non-zero ExpiresAt <= before).
	ListOrphaned(ctx context.Context, before time.Time, limit int) ([]Record, error)
	// Delete removes a record after its backing objects have been purged, returning ErrNotFound when absent.
	Delete(ctx context.Context, id string) error
}

// ObjectStore defines the storage port consumed by Pipeline, ScanWorker, and GCWorker.
// Implementations adapt backing stores such as github.com/abeta-dev/go-app-kit/storage.ScopedStore
// without coupling package upload to sibling packages or cloud SDKs.
type ObjectStore interface {
	Put(ctx context.Context, key, contentType string, body io.Reader) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	Promote(ctx context.Context, srcKey, dstKey, expectedSHA256 string) error
	PresignPutWithLength(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedPut, error)
}

// PostPresigner is an optional capability interface implemented by ObjectStore backends
// that support policy-constrained HTTP POST upload forms (such as AWS S3 and MinIO).
// Backends without POST policy support (such as Cloudflare R2) either omit this interface,
// return false from SupportsPresignPost, or return ErrUnsupportedOperation from PresignPost,
// causing Pipeline.Stage to fall back cleanly to PresignPutWithLength.
type PostPresigner interface {
	SupportsPresignPost() bool
	PresignPost(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (PresignedPost, error)
}

// ObjectStatter is an optional capability interface implemented by ObjectStore
// backends that can report an object's byte size (for example via HEAD) before
// opening and buffering or streaming payload bytes.
type ObjectStatter interface {
	StatSize(ctx context.Context, key string) (int64, error)
}

// CacheControlPresigner is an optional capability interface implemented by
// ObjectStore backends that can bind an explicit Cache-Control header (such as
// QuarantineCacheControl = "private, no-store") into presigned staging PUT URLs.
type CacheControlPresigner interface {
	PresignPutWithCacheControl(ctx context.Context, key, contentType string, contentLength int64, cacheControl string, ttl time.Duration) (PresignedPut, error)
}

// CacheControlObjectStore is an optional capability interface implemented by
// ObjectStore backends that can enforce an explicit Cache-Control header (such as
// QuarantineCacheControl = "private, no-store") during server-side object relocation.
type CacheControlObjectStore interface {
	PromoteWithCacheControl(ctx context.Context, srcKey, dstKey, expectedSHA256, cacheControl string) error
}

// LegalHoldChecker determines whether an upload record is protected by an active
// legal or compliance hold. Any error returned by HasLegalHold is treated fail-closed
// by GCWorker, blocking object and record deletion.
type LegalHoldChecker interface {
	HasLegalHold(ctx context.Context, record Record) (bool, error)
}

// LegalHoldCheckerFunc adapts a Go function to the LegalHoldChecker interface.
type LegalHoldCheckerFunc func(ctx context.Context, record Record) (bool, error)

// HasLegalHold invokes f(ctx, record), failing closed if f is nil.
func (f LegalHoldCheckerFunc) HasLegalHold(ctx context.Context, record Record) (bool, error) {
	if f == nil {
		return true, fmt.Errorf("%w: nil LegalHoldCheckerFunc", ErrInvalidConfig)
	}
	return f(ctx, record)
}

// AVScanner streams promoted upload bytes through an antivirus engine (adapting cleanly
// to github.com/abeta-dev/go-app-kit/avscan.Scanner via AVScannerFunc or a thin adapter).
// Malware detections must return either AVVerdict{Clean: false} or an error wrapping
// ErrMalwareDetected; any other error is treated fail-closed as a retryable scanner failure.
type AVScanner interface {
	Scan(ctx context.Context, r io.Reader) (AVVerdict, error)
}

// AVScannerFunc adapts a Go function to the AVScanner interface.
type AVScannerFunc func(ctx context.Context, r io.Reader) (AVVerdict, error)

// Scan invokes f(ctx, r), returning ErrInvalidConfig if f is nil.
func (f AVScannerFunc) Scan(ctx context.Context, r io.Reader) (AVVerdict, error) {
	if f == nil {
		return AVVerdict{}, fmt.Errorf("%w: nil AVScannerFunc", ErrInvalidConfig)
	}
	return f(ctx, r)
}

// Clock returns the current time. Defaults to time.Now when nil.
type Clock func() time.Time

// IDGenerator produces unique, URL-safe upload identifiers.
// Defaults to cryptographically random 128-bit identifiers when nil.
type IDGenerator func() (string, error)

// MetadataStripper optionally strips embedded metadata (such as EXIF/XMP/IPTC)
// from verified payload bytes before promotion.
type MetadataStripper func(data []byte, mime string) ([]byte, error)

// ScanEnqueuer optionally enqueues an asynchronous antivirus scan job (for example
// via an outbox or job queue) after Complete transitions an upload into StatusScanning.
type ScanEnqueuer func(ctx context.Context, record Record) error

// ScanVerdictHook optionally receives terminal antivirus verdict notifications
// after ScanWorker transitions an upload into StatusClean or StatusQuarantined.
type ScanVerdictHook func(ctx context.Context, record Record)
