// SPDX-License-Identifier: MIT

package storage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net/url"
	"os"
	"path"
	"reflect"
	"strings"
	"time"
	"unicode"

	"github.com/abeta-dev/go-libs/httputil"
)

const (
	defaultPublicPrefix          = "public/"
	defaultPrivatePrefix         = "private/"
	defaultCleanupTimeout        = 5 * time.Second
	defaultPromoteSpoolThreshold = 4 * 1024 * 1024 // 4 MiB in-memory threshold before 0600 temp-file spill
)

// Scope identifies whether an object key belongs to the public or private storage boundary.
type Scope string

const (
	// ScopePublic identifies objects routed to the public backing Store.
	ScopePublic Scope = "public"
	// ScopePrivate identifies objects routed to the private backing Store.
	ScopePrivate Scope = "private"
)

// ObjectInfo is a type alias for ObjectMeta representing immutable metadata and
// SHA-256 content digest of a stored or promoted object.
type ObjectInfo = ObjectMeta

var (
	// ErrScopeViolation is returned when an object key falls outside the configured
	// public/private scope prefixes or when PublicURL is requested for a non-public key.
	ErrScopeViolation = errors.New("storage: object key violates configured scope prefix")
	// ErrNilStore is returned when NewScopedStore receives a nil public or private Store.
	ErrNilStore = errors.New("storage: public and private backing stores must not be nil")
	// ErrInvalidScopePrefix is returned when a configured scope prefix is empty or fails key hygiene.
	ErrInvalidScopePrefix = errors.New("storage: invalid scope prefix")
	// ErrOverlappingScopePrefix is returned when public and private prefixes are identical or nested.
	ErrOverlappingScopePrefix = errors.New("storage: public and private scope prefixes must not overlap")
	// ErrChecksumMismatch is returned by Promote when an object's computed SHA-256 digest
	// does not match expectedSHA256.
	ErrChecksumMismatch = errors.New("storage: object SHA-256 checksum mismatch")
	// ErrUnsupportedOperation is returned by ScopedStore optional presigning capability
	// forwarding methods when the backing Store does not implement the requested operation.
	ErrUnsupportedOperation = errors.New("storage: backing store does not support this operation")
)

// ScopedOption configures a ScopedStore instance.
type ScopedOption func(*ScopedStore) error

// WithPublicPrefix sets the key prefix routed to the public backing Store (default: "public/").
func WithPublicPrefix(prefix string) ScopedOption {
	return func(s *ScopedStore) error {
		normalized, err := normalizeScopePrefix(prefix)
		if err != nil {
			return err
		}
		s.publicPrefix = normalized
		return nil
	}
}

// WithPrivatePrefix sets the key prefix routed to the private backing Store (default: "private/").
func WithPrivatePrefix(prefix string) ScopedOption {
	return func(s *ScopedStore) error {
		normalized, err := normalizeScopePrefix(prefix)
		if err != nil {
			return err
		}
		s.privatePrefix = normalized
		return nil
	}
}

// WithPublicBaseURL sets the HTTP/HTTPS base URL returned by PublicURL for ScopePublic keys.
func WithPublicBaseURL(baseURL string) ScopedOption {
	return func(s *ScopedStore) error {
		validated, err := validateBaseURL(baseURL)
		if err != nil {
			return err
		}
		s.publicBaseURL = validated
		return nil
	}
}

type promoteSpoolFile interface {
	io.ReadWriteSeeker
	io.Closer
	Name() string
}

func defaultCreatePromoteTemp(dir, pattern string) (promoteSpoolFile, error) {
	return os.CreateTemp(dir, pattern)
}

// ScopedStore routes object storage operations between dedicated public and private
// backing Store implementations based on strict key prefixes so private objects can
// never be written to or served from a public store.
type ScopedStore struct {
	publicStore    Store
	privateStore   Store
	publicPrefix   string
	privatePrefix  string
	publicBaseURL  string
	spoolThreshold int64
	createTemp     func(dir, pattern string) (promoteSpoolFile, error)
}

var (
	_ Store               = (*ScopedStore)(nil)
	_ OptionPresignGetter = (*ScopedStore)(nil)
	_ LengthPresignPutter = (*ScopedStore)(nil)
	_ OptionPresignPutter = (*ScopedStore)(nil)
	_ PostPresigner       = (*ScopedStore)(nil)
)

// NewScopedStore constructs a dual-scope isolation router backed by publicStore and privateStore.
// By default, keys starting with "public/" route to publicStore and keys starting with "private/"
// route to privateStore; all other keys are rejected with ErrScopeViolation.
func NewScopedStore(publicStore, privateStore Store, opts ...ScopedOption) (*ScopedStore, error) {
	if publicStore == nil || privateStore == nil {
		return nil, ErrNilStore
	}

	s := &ScopedStore{
		publicStore:    publicStore,
		privateStore:   privateStore,
		publicPrefix:   defaultPublicPrefix,
		privatePrefix:  defaultPrivatePrefix,
		spoolThreshold: defaultPromoteSpoolThreshold,
		createTemp:     defaultCreatePromoteTemp,
	}

	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(s); err != nil {
			return nil, err
		}
	}

	if prefixesOverlap(s.publicPrefix, s.privatePrefix) {
		return nil, ErrOverlappingScopePrefix
	}

	if s.publicBaseURL == "" {
		s.publicBaseURL = inferStoreBaseURL(publicStore)
	}

	return s, nil
}

func normalizeScopePrefix(prefix string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(prefix), "/")
	if err := ValidateKey(trimmed); err != nil {
		return "", ErrInvalidScopePrefix
	}
	return trimmed + "/", nil
}

func prefixesOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

func inferStoreBaseURL(store Store) string {
	switch concrete := store.(type) {
	case *MemoryStore:
		return concrete.baseURL
	case *LocalStore:
		return concrete.baseURL
	default:
		return ""
	}
}

// maxObjectBytesProvider is an optional capability interface implemented by Store backends
// (including MemoryStore, LocalStore, and external adapters such as storage/s3.Store) to
// report their configured maximum object size in bytes to ScopedStore.Promote.
type maxObjectBytesProvider interface {
	MaxObjectBytes() int64
}

func inferStoreMaxObjectBytes(store Store) int64 {
	if provider, ok := store.(maxObjectBytesProvider); ok {
		if limit := provider.MaxObjectBytes(); limit > 0 && limit < math.MaxInt64 {
			return limit
		}
	}
	return defaultMaxObjectBytes
}

// ScopeForKey validates key and returns the owning Scope (ScopePublic or ScopePrivate),
// or ErrScopeViolation if key falls outside both configured prefixes.
func (s *ScopedStore) ScopeForKey(key string) (Scope, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	if strings.HasPrefix(key, s.publicPrefix) {
		return ScopePublic, nil
	}
	if strings.HasPrefix(key, s.privatePrefix) {
		return ScopePrivate, nil
	}
	return "", ErrScopeViolation
}

func (s *ScopedStore) resolveStore(key string) (Store, error) {
	scope, err := s.ScopeForKey(key)
	if err != nil {
		return nil, err
	}
	if scope == ScopePublic {
		return s.publicStore, nil
	}
	return s.privateStore, nil
}

// Put validates the key scope and writes the object to the matching backing Store.
func (s *ScopedStore) Put(ctx context.Context, in PutInput) (ObjectMeta, error) {
	target, err := s.resolveStore(in.Key)
	if err != nil {
		return ObjectMeta{}, err
	}
	return target.Put(ctx, in)
}

// Get validates the key scope and retrieves the object from the matching backing Store.
func (s *ScopedStore) Get(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
	target, err := s.resolveStore(key)
	if err != nil {
		return nil, ObjectMeta{}, err
	}
	return target.Get(ctx, key)
}

// Head validates the key scope and returns object metadata from the matching backing Store.
func (s *ScopedStore) Head(ctx context.Context, key string) (ObjectMeta, error) {
	target, err := s.resolveStore(key)
	if err != nil {
		return ObjectMeta{}, err
	}
	return target.Head(ctx, key)
}

// Delete validates the key scope and removes the object from the matching backing Store.
func (s *ScopedStore) Delete(ctx context.Context, key string) error {
	target, err := s.resolveStore(key)
	if err != nil {
		return err
	}
	return target.Delete(ctx, key)
}

// PresignGet validates the key scope and delegates presigned GET URL creation to the matching Store.
func (s *ScopedStore) PresignGet(ctx context.Context, key string, ttl time.Duration) (PresignedURL, error) {
	target, err := s.resolveStore(key)
	if err != nil {
		return PresignedURL{}, err
	}
	return target.PresignGet(ctx, key, ttl)
}

// PresignPut validates the key scope and delegates presigned PUT URL creation to the matching Store.
func (s *ScopedStore) PresignPut(ctx context.Context, key, contentType string, ttl time.Duration) (PresignedURL, error) {
	target, err := s.resolveStore(key)
	if err != nil {
		return PresignedURL{}, err
	}
	return target.PresignPut(ctx, key, contentType, ttl)
}

// PresignGetWithOptions validates the key scope and delegates presigned GET URL creation with
// response header overrides to the matching Store when it implements OptionPresignGetter,
// or returns ErrUnsupportedOperation otherwise.
func (s *ScopedStore) PresignGetWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignOptions) (PresignedURL, error) {
	if err := ctx.Err(); err != nil {
		return PresignedURL{}, err
	}
	target, err := s.resolveStore(key)
	if err != nil {
		return PresignedURL{}, err
	}
	getter, ok := target.(OptionPresignGetter)
	if !ok {
		return PresignedURL{}, ErrUnsupportedOperation
	}
	return getter.PresignGetWithOptions(ctx, key, ttl, opts)
}

// PresignPutWithLength validates the key scope and delegates Content-Length-bound presigned
// PUT request creation to the matching Store when it implements LengthPresignPutter (or the
// compatible structural bridge for optional submodules), or returns ErrUnsupportedOperation.
func (s *ScopedStore) PresignPutWithLength(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedRequest, error) {
	if err := ctx.Err(); err != nil {
		return PresignedRequest{}, err
	}
	target, err := s.resolveStore(key)
	if err != nil {
		return PresignedRequest{}, err
	}
	if putter, ok := target.(LengthPresignPutter); ok {
		return putter.PresignPutWithLength(ctx, key, contentType, contentLength, ttl)
	}
	if bridge, ok := target.(rawLengthPresignPutter); ok {
		u, headers, err := bridge.PresignPutLengthRequest(ctx, key, contentType, contentLength, ttl)
		if err != nil {
			return PresignedRequest{}, err
		}
		return PresignedRequest{
			URL:       u.URL,
			Method:    u.Method,
			ExpiresAt: u.ExpiresAt,
			Signature: u.Signature,
			Headers:   cloneMetadata(headers),
		}, nil
	}
	return PresignedRequest{}, ErrUnsupportedOperation
}

// PresignPutWithOptions validates the key scope and delegates option-configured presigned
// PUT request creation to the matching Store when it implements OptionPresignPutter (or the
// compatible structural bridge for optional submodules), or returns ErrUnsupportedOperation.
func (s *ScopedStore) PresignPutWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignPutOptions) (PresignedRequest, error) {
	if err := ctx.Err(); err != nil {
		return PresignedRequest{}, err
	}
	target, err := s.resolveStore(key)
	if err != nil {
		return PresignedRequest{}, err
	}
	if putter, ok := target.(OptionPresignPutter); ok {
		return putter.PresignPutWithOptions(ctx, key, ttl, opts)
	}
	if bridge, ok := target.(rawOptionPresignPutter); ok {
		u, headers, err := bridge.PresignPutOptionRequest(
			ctx, key, opts.ContentType, opts.ContentLength, opts.CacheControl, opts.OmitContentLengthHeader, ttl,
		)
		if err != nil {
			return PresignedRequest{}, err
		}
		return PresignedRequest{
			URL:       u.URL,
			Method:    u.Method,
			ExpiresAt: u.ExpiresAt,
			Signature: u.Signature,
			Headers:   cloneMetadata(headers),
		}, nil
	}
	return PresignedRequest{}, ErrUnsupportedOperation
}

// PresignPost validates the key scope and delegates policy-constrained presigned POST form
// creation to the matching Store when it implements PostPresigner (or the compatible structural
// bridge for optional submodules), or returns ErrUnsupportedOperation.
func (s *ScopedStore) PresignPost(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (PresignedPost, error) {
	if err := ctx.Err(); err != nil {
		return PresignedPost{}, err
	}
	target, err := s.resolveStore(key)
	if err != nil {
		return PresignedPost{}, err
	}
	if poster, ok := target.(PostPresigner); ok {
		return poster.PresignPost(ctx, key, contentType, minBytes, maxBytes, ttl)
	}
	if bridge, ok := target.(rawPostPresigner); ok {
		rawURL, formData, expiresAt, err := bridge.PresignPostForm(ctx, key, contentType, minBytes, maxBytes, ttl)
		if err != nil {
			return PresignedPost{}, err
		}
		return PresignedPost{
			URL:       rawURL,
			FormData:  cloneMetadata(formData),
			ExpiresAt: expiresAt,
		}, nil
	}
	return PresignedPost{}, ErrUnsupportedOperation
}

// PublicURL constructs the unauthenticated public HTTP/HTTPS URL for a ScopePublic object key.
// Private or unscoped keys are always rejected with ErrScopeViolation.
func (s *ScopedStore) PublicURL(key string) (string, error) {
	scope, err := s.ScopeForKey(key)
	if err != nil {
		return "", err
	}
	if scope != ScopePublic {
		return "", ErrScopeViolation
	}
	if s.publicBaseURL == "" {
		return "", ErrInvalidBaseURL
	}
	return fmt.Sprintf("%s/%s", s.publicBaseURL, escapeKeyPath(key)), nil
}

func escapeKeyPath(key string) string {
	segments := strings.Split(key, "/")
	for i, seg := range segments {
		segments[i] = url.PathEscape(seg)
	}
	return strings.Join(segments, "/")
}

func sameStore(a, b Store) bool {
	if a == nil || b == nil {
		return false
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb || !ta.Comparable() {
		return false
	}
	return a == b
}

func supportsVerifiedSHA256(store Store) bool {
	v, ok := store.(VerifiedSHA256Store)
	return ok && v.VerifiedSHA256()
}

func cleanupDestination(ctx context.Context, store Store, dstKey string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCleanupTimeout)
	defer cancel()
	return store.Delete(cleanupCtx, dstKey)
}

func verifyCopiedDestination(ctx context.Context, dstStore Store, dstKey, dstSHA256Hex, expected string) (handled bool, err error) {
	if dstSHA256Hex == "" {
		if delErr := cleanupDestination(ctx, dstStore, dstKey); delErr != nil {
			return true, fmt.Errorf("storage: cleanup unverified destination after copy: %w", delErr)
		}
		return false, nil
	}
	if !hmac.Equal([]byte(strings.ToLower(dstSHA256Hex)), []byte(expected)) {
		if delErr := cleanupDestination(ctx, dstStore, dstKey); delErr != nil {
			return true, errors.Join(ErrChecksumMismatch, fmt.Errorf("storage: cleanup mismatched destination after copy: %w", delErr))
		}
		return true, ErrChecksumMismatch
	}
	return true, nil
}

func verifyCopiedHead(ctx context.Context, dstStore Store, dstKey, expectedSHA256, expected string) (info ObjectInfo, handled bool, err error) {
	dstMeta, err := dstStore.Head(ctx, dstKey)
	if err != nil {
		if expectedSHA256 != "" {
			if delErr := cleanupDestination(ctx, dstStore, dstKey); delErr != nil && !errors.Is(delErr, ErrObjectNotFound) {
				return ObjectInfo{}, true, errors.Join(err, fmt.Errorf("storage: cleanup unverified destination after head error: %w", delErr))
			}
		}
		return ObjectInfo{}, true, err
	}
	if expectedSHA256 != "" {
		if okHandled, verifyErr := verifyCopiedDestination(ctx, dstStore, dstKey, dstMeta.SHA256Hex, expected); !okHandled || verifyErr != nil {
			return ObjectInfo{}, okHandled, verifyErr
		}
	}
	return dstMeta, true, nil
}

func verifyPreCopyDigest(
	ctx context.Context,
	srcStore, dstStore Store,
	srcMeta ObjectMeta,
	dstKey, expectedSHA256 string,
) (expected string, canCopy bool, err error) {
	if !supportsVerifiedSHA256(srcStore) || !supportsVerifiedSHA256(dstStore) {
		return "", false, nil
	}
	if srcMeta.SHA256Hex == "" {
		return "", false, nil
	}
	expected = strings.ToLower(strings.TrimSpace(expectedSHA256))
	if !hmac.Equal([]byte(strings.ToLower(srcMeta.SHA256Hex)), []byte(expected)) {
		return "", false, ErrChecksumMismatch
	}
	// Never risk overwriting or deleting a pre-existing destination before verifying
	// the payload digest; fall back to hash-before-write streaming verification.
	_, dstErr := dstStore.Head(ctx, dstKey)
	if dstErr == nil {
		return "", false, nil
	}
	if !errors.Is(dstErr, ErrObjectNotFound) {
		return "", false, dstErr
	}
	return expected, true, nil
}

func (s *ScopedStore) tryPromoteServerSide(
	ctx context.Context,
	srcStore, dstStore Store,
	copyFn func(context.Context) error,
	srcKey, dstKey, expectedSHA256 string,
) (info ObjectInfo, handled bool, err error) {
	srcMeta, err := srcStore.Head(ctx, srcKey)
	if err != nil {
		return ObjectInfo{}, true, err
	}
	if srcMeta.SizeBytes < 0 {
		return ObjectInfo{}, false, nil
	}
	if maxBytes := inferStoreMaxObjectBytes(dstStore); srcMeta.SizeBytes > maxBytes {
		return ObjectInfo{}, true, ErrObjectTooLarge
	}
	var expected string
	if expectedSHA256 != "" {
		var canCopy bool
		expected, canCopy, err = verifyPreCopyDigest(ctx, srcStore, dstStore, srcMeta, dstKey, expectedSHA256)
		if err != nil {
			return ObjectInfo{}, true, err
		}
		if !canCopy {
			return ObjectInfo{}, false, nil
		}
	}

	if err := copyFn(ctx); err != nil {
		return ObjectInfo{}, true, err
	}
	dstMeta, okHandled, verifyErr := verifyCopiedHead(ctx, dstStore, dstKey, expectedSHA256, expected)
	if !okHandled || verifyErr != nil {
		return ObjectInfo{}, okHandled, verifyErr
	}
	if err := srcStore.Delete(ctx, srcKey); err != nil {
		return dstMeta, true, err
	}
	return dstMeta, true, nil
}

func selectServerSideCopy(srcStore, dstStore Store, srcKey, dstKey string) func(context.Context) error {
	if sameStore(srcStore, dstStore) {
		if copier, ok := srcStore.(Copier); ok {
			return func(c context.Context) error { return copier.Copy(c, srcKey, dstKey) }
		}
		return nil
	}
	if cbc, ok := dstStore.(CrossBucketCopier); ok && cbc.CanCopyFrom(srcStore) {
		return func(c context.Context) error { return cbc.CopyFromStore(c, srcStore, srcKey, dstKey) }
	}
	return nil
}

func resolvePromoteCacheControl(srcStore, dstStore Store, srcCacheControl string) string {
	if !sameStore(srcStore, dstStore) {
		if provider, ok := dstStore.(DefaultCacheControlProvider); ok && provider.DefaultCacheControl() != "" {
			return ""
		}
	}
	return srcCacheControl
}

type spooledPromoteBody struct {
	reader    io.Reader
	sha256Hex string
	cleanup   func()
}

func (s *ScopedStore) spoolPromoteBody(rc io.ReadCloser, maxBytes int64) (spooledPromoteBody, error) {
	defer func() { _ = rc.Close() }()

	hasher := sha256.New()
	tee := io.TeeReader(rc, hasher)
	threshold := min(s.spoolThreshold, maxBytes)

	var mem bytes.Buffer
	n, err := io.Copy(&mem, io.LimitReader(tee, threshold+1))
	if err != nil {
		return spooledPromoteBody{}, err
	}
	if n > maxBytes {
		return spooledPromoteBody{}, ErrObjectTooLarge
	}
	if n <= threshold {
		return spooledPromoteBody{
			reader:    bytes.NewReader(mem.Bytes()),
			sha256Hex: hex.EncodeToString(hasher.Sum(nil)),
			cleanup:   func() {},
		}, nil
	}
	return s.spillPromoteToTemp(tee, hasher, &mem, n, maxBytes)
}

func (s *ScopedStore) spillPromoteToTemp(
	tee io.Reader,
	hasher hash.Hash,
	mem *bytes.Buffer,
	initialBytes, maxBytes int64,
) (spooledPromoteBody, error) {
	f, err := s.createTemp("", "abeta-storage-promote-*")
	if err != nil {
		return spooledPromoteBody{}, err
	}
	cleanup := func() {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
	}
	if _, err := f.Write(mem.Bytes()); err != nil {
		cleanup()
		return spooledPromoteBody{}, err
	}
	mem.Reset()

	more, err := io.Copy(f, io.LimitReader(tee, maxBytes-initialBytes+1))
	if err != nil {
		cleanup()
		return spooledPromoteBody{}, err
	}
	if initialBytes+more > maxBytes {
		cleanup()
		return spooledPromoteBody{}, ErrObjectTooLarge
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return spooledPromoteBody{}, err
	}
	return spooledPromoteBody{
		reader:    f,
		sha256Hex: hex.EncodeToString(hasher.Sum(nil)),
		cleanup:   cleanup,
	}, nil
}

// Promote safely promotes a staged object at srcKey to dstKey (within or across scopes).
// Both keys are validated via ValidateKey and scope prefix rules; if expectedSHA256 is non-empty,
// the payload's actual SHA-256 hex digest is verified in constant time before writing to dstKey
// (returning ErrChecksumMismatch on mismatch). When srcKey and dstKey share the same backing
// Store implementing Copier, or when the destination Store implements CrossBucketCopier and
// reports CanCopyFrom(srcStore), Promote enforces MaxObjectBytes via Head and performs a
// zero-RAM server-side copy (gating expectedSHA256 trust behind VerifiedSHA256Store so mutable
// client-supplied metadata like S3 x-amz-meta-sha256 can never bypass digest verification);
// otherwise it streams through a bounded in-memory threshold (4 MiB) spilling larger payloads
// to an owner-only 0600 temporary file while computing SHA-256 on the fly via io.TeeReader
// (respecting destination DefaultCacheControlProvider across distinct stores). Once dstKey is
// durably written, srcKey is deleted.
func (s *ScopedStore) Promote(ctx context.Context, srcKey, dstKey, expectedSHA256 string) (ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return ObjectInfo{}, err
	}

	srcStore, err := s.resolveStore(srcKey)
	if err != nil {
		return ObjectInfo{}, err
	}
	dstStore, err := s.resolveStore(dstKey)
	if err != nil {
		return ObjectInfo{}, err
	}
	if srcKey == dstKey {
		return ObjectInfo{}, ErrInvalidKey
	}

	if copyFn := selectServerSideCopy(srcStore, dstStore, srcKey, dstKey); copyFn != nil {
		info, handled, copyErr := s.tryPromoteServerSide(ctx, srcStore, dstStore, copyFn, srcKey, dstKey, expectedSHA256)
		if handled {
			return info, copyErr
		}
	}

	rc, srcMeta, err := srcStore.Get(ctx, srcKey)
	if err != nil {
		return ObjectInfo{}, err
	}
	maxBytes := inferStoreMaxObjectBytes(dstStore)
	spooled, err := s.spoolPromoteBody(rc, maxBytes)
	if err != nil {
		return ObjectInfo{}, err
	}
	defer spooled.cleanup()

	if expectedSHA256 != "" {
		expected := strings.ToLower(strings.TrimSpace(expectedSHA256))
		if !hmac.Equal([]byte(spooled.sha256Hex), []byte(expected)) {
			return ObjectInfo{}, ErrChecksumMismatch
		}
	}

	dstMeta, err := dstStore.Put(ctx, PutInput{
		Key:          dstKey,
		ContentType:  srcMeta.ContentType,
		CacheControl: resolvePromoteCacheControl(srcStore, dstStore, srcMeta.CacheControl),
		Body:         spooled.reader,
		Metadata:     srcMeta.Metadata,
	})
	if err != nil {
		return ObjectInfo{}, err
	}

	if err := srcStore.Delete(ctx, srcKey); err != nil {
		return dstMeta, err
	}
	return dstMeta, nil
}

// PresignOptions configures optional signed HTTP response header overrides on presigned GET URLs.
type PresignOptions struct {
	Filename    string
	Attachment  bool
	ContentType string
}

// PresignedRequest describes a presigned HTTP request together with the exact HTTP
// headers that the client must send for signature verification.
type PresignedRequest struct {
	URL       string
	Method    string
	ExpiresAt time.Time
	Signature string
	Headers   map[string]string
}

// PresignPutOptions configures presigned PUT URL generation with optional exact
// Content-Length signing, browser fetch()-safe Content-Length header omission,
// and optional signed Cache-Control binding.
type PresignPutOptions struct {
	ContentType             string
	ContentLength           int64
	CacheControl            string
	OmitContentLengthHeader bool
}

// PresignedPost describes a policy-constrained HTTP POST upload form (such as an S3 POST policy).
type PresignedPost struct {
	URL       string
	FormData  map[string]string
	ExpiresAt time.Time
}

// OptionPresignGetter is an optional capability interface implemented by Store backends
// that support generating presigned GET URLs with response header overrides.
type OptionPresignGetter interface {
	PresignGetWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignOptions) (PresignedURL, error)
}

// LengthPresignPutter is an optional capability interface implemented by Store backends
// that support generating Content-Length-bound presigned PUT requests.
type LengthPresignPutter interface {
	PresignPutWithLength(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedRequest, error)
}

// OptionPresignPutter is an optional capability interface implemented by Store backends
// that support generating presigned PUT requests with PresignPutOptions.
type OptionPresignPutter interface {
	PresignPutWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignPutOptions) (PresignedRequest, error)
}

// PostPresigner is an optional capability interface implemented by Store backends
// that support generating policy-constrained HTTP POST upload forms.
type PostPresigner interface {
	PresignPost(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (PresignedPost, error)
}

type rawLengthPresignPutter interface {
	PresignPutLengthRequest(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedURL, map[string]string, error)
}

type rawOptionPresignPutter interface {
	PresignPutOptionRequest(ctx context.Context, key, contentType string, contentLength int64, cacheControl string, omitContentLengthHeader bool, ttl time.Duration) (PresignedURL, map[string]string, error)
}

type rawPostPresigner interface {
	PresignPostForm(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (string, map[string]string, time.Time, error)
}

// PresignGetWithOptions generates an HMAC-SHA256 signed presigned GET URL with optional
// RFC 5987 Content-Disposition ("attachment; filename=\"...\"" + UTF-8 filename* for non-ASCII)
// and response-content-type query parameters cryptographically bound inside the canonical signature.
//
// URLs returned by PresignGetWithOptions are verifiable via VerifyPresignedURL as well as
// (*MemoryStore).VerifyPresignedURL and (*LocalStore).VerifyPresignedURL.
func PresignGetWithOptions(baseURL, key string, expiry time.Duration, secret []byte, opts PresignOptions) (string, error) {
	validatedBaseURL, err := validateBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	res, err := presignGetWithOptions(context.Background(), validatedBaseURL, secret, time.Now, key, expiry, opts)
	if err != nil {
		return "", err
	}
	return res.URL, nil
}

func buildContentDisposition(filename string, attachment bool) string {
	cleanName := sanitizeDispositionFilename(filename)
	if cleanName == "" {
		if attachment {
			return "attachment"
		}
		return ""
	}
	dispType := "inline"
	if attachment {
		dispType = "attachment"
	}
	return httputil.FormatContentDisposition(dispType, cleanName, "")
}

func isUnsafeHeaderRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

func sanitizeDispositionFilename(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if isUnsafeHeaderRune(r) || r == '"' || r == ';' {
			continue
		}
		if r == '\\' {
			b.WriteByte('/')
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return ""
	}
	base := strings.TrimSpace(path.Base(cleaned))
	if base == "" || base == "." || base == ".." || base == "/" {
		return ""
	}
	return base
}

func sanitizeHeaderValue(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if isUnsafeHeaderRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
