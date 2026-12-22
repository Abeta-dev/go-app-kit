// Package storage provides a zero-leak object storage abstraction and
// deterministic HMAC-SHA256 presigned URL engine for archiving generated PDF
// tax invoices, compliance documents, and streaming CSV export artifacts.
package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxObjectBytes int64 = 64 * 1024 * 1024 // 64 MiB
	maxCacheControlBytes        = 1024
)

var (
	// ErrInvalidKey is returned when an object key is empty, starts or ends with a slash,
	// contains path traversal segments (".."), backslashes, or null bytes.
	ErrInvalidKey = errors.New("storage: invalid object key")
	// ErrObjectNotFound is returned when the requested object key does not exist.
	ErrObjectNotFound = errors.New("storage: object not found")
	// ErrObjectTooLarge is returned when an object payload exceeds the configured maximum byte limit.
	ErrObjectTooLarge = errors.New("storage: object exceeds maximum allowed size")
	// ErrEmptyContentType is returned when an upload or presigned PUT omits a MIME content type.
	ErrEmptyContentType = errors.New("storage: content type must not be empty")
	// ErrInvalidExpiry is returned when a presigned URL TTL is non-positive or the URL has expired.
	ErrInvalidExpiry = errors.New("storage: invalid or expired presigned URL TTL")
	// ErrInvalidBaseURL is returned when the configured base URL is empty or lacks a valid scheme and host.
	ErrInvalidBaseURL = errors.New("storage: invalid base URL")
	// ErrEmptySigningSecret is returned when the configured HMAC signing secret is empty.
	ErrEmptySigningSecret = errors.New("storage: signing secret must not be empty")
	// ErrInvalidSignature is returned when a presigned URL fails constant-time HMAC signature verification,
	// contains malformed or duplicated signed query parameters, or contains unsafe control characters.
	ErrInvalidSignature = errors.New("storage: invalid presigned URL signature")
	// ErrInvalidCacheControl is returned when a CacheControl header value exceeds 1024 bytes
	// or contains bytes outside RFC 9111 printable US-ASCII (0x20..0x7e).
	ErrInvalidCacheControl = errors.New("storage: invalid cache-control header")
)

// ObjectMeta describes the immutable metadata and SHA-256 content digest of a stored object.
type ObjectMeta struct {
	Key          string
	ContentType  string
	CacheControl string
	SizeBytes    int64
	SHA256Hex    string
	CreatedAt    time.Time
	Metadata     map[string]string
}

// SetCacheControl sets m.CacheControl. Optional adapter submodules compiled against
// earlier root releases may invoke this via structural interface assertion.
func (m *ObjectMeta) SetCacheControl(cacheControl string) {
	m.CacheControl = cacheControl
}

// PutInput encapsulates the parameters for storing an object.
type PutInput struct {
	Key          string
	ContentType  string
	CacheControl string
	Body         io.Reader
	Metadata     map[string]string
}

// CacheControlValue returns in.CacheControl. Optional adapter submodules compiled against
// earlier root releases may read this via structural interface assertion.
func (in PutInput) CacheControlValue() string {
	return in.CacheControl
}

// CopyOptions configures optional HTTP header and user-metadata replacement on copy operations.
type CopyOptions struct {
	ContentType     string
	CacheControl    string
	Metadata        map[string]string
	ReplaceMetadata bool
}

// PresignedURL represents a time-bounded, HMAC-SHA256-authenticated object download or upload URL.
type PresignedURL struct {
	URL       string
	Method    string
	ExpiresAt time.Time
	Signature string
}

// Store defines the contract for enterprise object storage and presigned URL generation.
type Store interface {
	Put(ctx context.Context, in PutInput) (ObjectMeta, error)
	Get(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error)
	Head(ctx context.Context, key string) (ObjectMeta, error)
	Delete(ctx context.Context, key string) error
	PresignGet(ctx context.Context, key string, ttl time.Duration) (PresignedURL, error)
	PresignPut(ctx context.Context, key, contentType string, ttl time.Duration) (PresignedURL, error)
}

// Copier is an optional capability interface implemented by Store backends that support
// server-side or zero-RAM object copying (e.g., S3/R2 CopyObject, LocalStore atomic file copy,
// or MemoryStore copy). ScopedStore.Promote automatically uses Copier when srcKey and dstKey
// resolve to the same backing Store.
type Copier interface {
	Copy(ctx context.Context, srcKey, dstKey string) error
}

// OptionCopier is an optional capability interface implemented by Store backends
// that support copying an object while overriding Content-Type, Cache-Control,
// or user metadata.
type OptionCopier interface {
	CopyWithOptions(ctx context.Context, srcKey, dstKey string, opts CopyOptions) error
}

// CrossBucketCopier is an optional capability interface implemented by Store backends
// (such as storage/s3.Store) that support zero-RAM server-side copying from a distinct
// compatible source Store (for example, promoting from a private staging bucket into a
// public bucket on the same S3 client).
//
// CanCopyFrom reports whether the receiver can execute a server-side copy from src
// without buffering payload bytes in memory. CopyFromStore performs the copy and MUST
// enforce cross-store Cache-Control isolation: apply the destination store's configured
// default Cache-Control, or clear Cache-Control when no destination default is set,
// rather than inheriting the source store's Cache-Control header.
type CrossBucketCopier interface {
	CanCopyFrom(src Store) bool
	CopyFromStore(ctx context.Context, src Store, srcKey, dstKey string) error
}

// VerifiedSHA256Store is an optional capability interface implemented by Store backends
// whose Head().SHA256Hex is server-computed or cryptographically verified against stored
// payload bytes (never mutable client-supplied metadata such as S3 x-amz-meta-sha256).
//
// ScopedStore.Promote only trusts Head().SHA256Hex on the zero-RAM server-side copy path
// when expectedSHA256 is non-empty if both source and destination stores implement
// VerifiedSHA256Store and report VerifiedSHA256() == true; otherwise Promote
// falls back to bounded streaming SHA-256 verification over the actual payload bytes.
type VerifiedSHA256Store interface {
	VerifiedSHA256() bool
}

// DefaultCacheControlProvider is an optional capability interface implemented by Store
// backends (such as storage/s3.Store) that configure a scope-level default Cache-Control
// HTTP header. When ScopedStore.Promote falls back to streaming across distinct stores
// and the destination store reports a non-empty DefaultCacheControl(), Promote leaves
// PutInput.CacheControl empty so the destination scope default applies instead of leaking
// the source store's Cache-Control header.
type DefaultCacheControlProvider interface {
	DefaultCacheControl() string
}

// ValidateKey enforces strict object key hygiene, rejecting empty keys,
// leading or trailing slashes, empty segments, "." or ".." path traversal segments,
// backslashes, ASCII control characters (including null bytes and CRLF),
// and URL query/fragment delimiters ("?" and "#").
func ValidateKey(key string) error {
	if key == "" || strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return ErrInvalidKey
	}
	if strings.ContainsAny(key, "\\?#") || hasControlChar(key) {
		return ErrInvalidKey
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ErrInvalidKey
		}
	}
	return nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateCacheControl(raw string) (string, error) {
	if len(raw) > maxCacheControlBytes {
		return "", ErrInvalidCacheControl
	}
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] > 0x7e {
			return "", ErrInvalidCacheControl
		}
	}
	return strings.TrimSpace(raw), nil
}

func validateCopyKeys(ctx context.Context, srcKey, dstKey string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateKey(srcKey); err != nil {
		return err
	}
	if err := ValidateKey(dstKey); err != nil {
		return err
	}
	if srcKey == dstKey {
		return ErrInvalidKey
	}
	return nil
}

func resolveCopyMeta(srcMeta ObjectMeta, opts CopyOptions) (contentType, cacheControl string, metadata map[string]string, err error) {
	contentType = srcMeta.ContentType
	if opts.ContentType != "" {
		trimmed := strings.TrimSpace(opts.ContentType)
		if trimmed == "" || strings.IndexFunc(opts.ContentType, isUnsafeHeaderRune) >= 0 {
			return "", "", nil, ErrEmptyContentType
		}
		contentType = trimmed
	}

	cacheControl = srcMeta.CacheControl
	if opts.ReplaceMetadata {
		cacheControl = ""
	}
	if opts.CacheControl != "" {
		cc, ccErr := validateCacheControl(opts.CacheControl)
		if ccErr != nil {
			return "", "", nil, ccErr
		}
		if cc != "" {
			cacheControl = cc
		}
	}

	switch {
	case opts.ReplaceMetadata:
		metadata = cloneMetadata(opts.Metadata)
	case len(opts.Metadata) > 0:
		merged := cloneMetadata(srcMeta.Metadata)
		if merged == nil {
			merged = make(map[string]string, len(opts.Metadata))
		}
		for k, v := range opts.Metadata {
			merged[k] = v
		}
		metadata = merged
	default:
		metadata = cloneMetadata(srcMeta.Metadata)
	}
	return contentType, cacheControl, metadata, nil
}

func validatePutInput(ctx context.Context, in PutInput) (contentType, cacheControl string, err error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if err := ValidateKey(in.Key); err != nil {
		return "", "", err
	}
	if strings.IndexFunc(in.ContentType, isUnsafeHeaderRune) >= 0 {
		return "", "", ErrEmptyContentType
	}
	contentType = strings.TrimSpace(in.ContentType)
	if contentType == "" {
		return "", "", ErrEmptyContentType
	}
	cacheControl, err = validateCacheControl(in.CacheControl)
	if err != nil {
		return "", "", err
	}
	return contentType, cacheControl, nil
}

// Option configures a MemoryStore instance.
type Option func(*MemoryStore) error

// WithMaxObjectBytes sets the maximum allowed object size in bytes.
func WithMaxObjectBytes(limit int64) Option {
	return func(s *MemoryStore) error {
		if limit <= 0 || limit == math.MaxInt64 {
			return ErrObjectTooLarge
		}
		s.maxObjectBytes = limit
		return nil
	}
}

// WithBaseURL configures the base HTTP/HTTPS endpoint used when constructing presigned URLs.
func WithBaseURL(baseURL string) Option {
	return func(s *MemoryStore) error {
		validated, err := validateBaseURL(baseURL)
		if err != nil {
			return err
		}
		s.baseURL = validated
		return nil
	}
}

// WithSigningSecret configures the HMAC-SHA256 secret key used to sign and verify presigned URLs.
func WithSigningSecret(secret []byte) Option {
	return func(s *MemoryStore) error {
		if len(secret) == 0 {
			return ErrEmptySigningSecret
		}
		s.signingSecret = append([]byte(nil), secret...)
		return nil
	}
}

// WithClock configures a deterministic clock source for timestamps and presigned URL expiration checks.
func WithClock(nowFunc func() time.Time) Option {
	return func(s *MemoryStore) error {
		if nowFunc != nil {
			s.now = nowFunc
		}
		return nil
	}
}

type storedObject struct {
	meta ObjectMeta
	data []byte
}

// MemoryStore is a thread-safe, zero-leak in-memory implementation of Store with
// SHA-256 content addressing, size limits, and HMAC-SHA256 presigned URL support.
type MemoryStore struct {
	mu             sync.RWMutex
	objects        map[string]storedObject
	maxObjectBytes int64
	baseURL        string
	signingSecret  []byte
	now            func() time.Time
}

// NewMemoryStore initializes a new MemoryStore with the provided functional options.
func NewMemoryStore(opts ...Option) (*MemoryStore, error) {
	store := &MemoryStore{
		objects:        make(map[string]storedObject),
		maxObjectBytes: defaultMaxObjectBytes,
		baseURL:        "https://storage.local",
		now:            time.Now,
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(store); err != nil {
			return nil, err
		}
	}
	return store, nil
}

// MaxObjectBytes returns the configured maximum object size limit in bytes.
func (s *MemoryStore) MaxObjectBytes() int64 {
	return s.maxObjectBytes
}

// Put validates the key and content type, streams the body up to maxObjectBytes,
// computes the SHA-256 hex digest, and stores an immutable copy in memory.
func (s *MemoryStore) Put(ctx context.Context, in PutInput) (ObjectMeta, error) {
	contentType, cacheControl, err := validatePutInput(ctx, in)
	if err != nil {
		return ObjectMeta{}, err
	}

	var data []byte
	if in.Body != nil {
		limited := io.LimitReader(in.Body, s.maxObjectBytes+1)
		buf, err := io.ReadAll(limited)
		if err != nil {
			return ObjectMeta{}, err
		}
		if int64(len(buf)) > s.maxObjectBytes {
			return ObjectMeta{}, ErrObjectTooLarge
		}
		data = buf
	}

	sum := sha256.Sum256(data)
	meta := ObjectMeta{
		Key:          in.Key,
		ContentType:  contentType,
		CacheControl: cacheControl,
		SizeBytes:    int64(len(data)),
		SHA256Hex:    hex.EncodeToString(sum[:]),
		CreatedAt:    s.now().UTC(),
		Metadata:     cloneMetadata(in.Metadata),
	}

	s.mu.Lock()
	s.objects[in.Key] = storedObject{
		meta: meta,
		data: data,
	}
	s.mu.Unlock()

	return cloneObjectMeta(meta), nil
}

// Get retrieves an object reader and its cloned metadata by key.
func (s *MemoryStore) Get(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, ObjectMeta{}, err
	}
	if err := ValidateKey(key); err != nil {
		return nil, ObjectMeta{}, err
	}

	s.mu.RLock()
	obj, ok := s.objects[key]
	s.mu.RUnlock()
	if !ok {
		return nil, ObjectMeta{}, ErrObjectNotFound
	}

	bufCopy := append([]byte(nil), obj.data...)
	return io.NopCloser(bytes.NewReader(bufCopy)), cloneObjectMeta(obj.meta), nil
}

// Head returns the object's cloned metadata without copying its payload bytes.
func (s *MemoryStore) Head(ctx context.Context, key string) (ObjectMeta, error) {
	if err := ctx.Err(); err != nil {
		return ObjectMeta{}, err
	}
	if err := ValidateKey(key); err != nil {
		return ObjectMeta{}, err
	}

	s.mu.RLock()
	obj, ok := s.objects[key]
	s.mu.RUnlock()
	if !ok {
		return ObjectMeta{}, ErrObjectNotFound
	}

	return cloneObjectMeta(obj.meta), nil
}

// Delete removes an object from the store by key.
func (s *MemoryStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateKey(key); err != nil {
		return err
	}

	s.mu.Lock()
	_, ok := s.objects[key]
	if ok {
		delete(s.objects, key)
	}
	s.mu.Unlock()

	if !ok {
		return ErrObjectNotFound
	}
	return nil
}

var (
	_ Copier              = (*MemoryStore)(nil)
	_ OptionCopier        = (*MemoryStore)(nil)
	_ VerifiedSHA256Store = (*MemoryStore)(nil)
	_ OptionPresignGetter = (*MemoryStore)(nil)
)

// VerifiedSHA256 reports true because MemoryStore computes SHA-256 directly
// over stored payload bytes on Put and never exposes mutable client-supplied digests.
func (s *MemoryStore) VerifiedSHA256() bool {
	return true
}

// Copy duplicates an object within the in-memory store from srcKey to dstKey.
func (s *MemoryStore) Copy(ctx context.Context, srcKey, dstKey string) error {
	return s.CopyWithOptions(ctx, srcKey, dstKey, CopyOptions{})
}

// CopyWithOptions duplicates an object within the in-memory store while applying
// optional Content-Type, Cache-Control, and metadata replacement rules.
func (s *MemoryStore) CopyWithOptions(ctx context.Context, srcKey, dstKey string, opts CopyOptions) error {
	if err := validateCopyKeys(ctx, srcKey, dstKey); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	obj, ok := s.objects[srcKey]
	if !ok {
		return ErrObjectNotFound
	}
	contentType, cacheControl, metadata, err := resolveCopyMeta(obj.meta, opts)
	if err != nil {
		return err
	}
	dstMeta := cloneObjectMeta(obj.meta)
	dstMeta.Key = dstKey
	dstMeta.ContentType = contentType
	dstMeta.CacheControl = cacheControl
	dstMeta.Metadata = metadata
	dstMeta.CreatedAt = s.now().UTC()
	s.objects[dstKey] = storedObject{
		meta: dstMeta,
		data: append([]byte(nil), obj.data...),
	}
	return nil
}

// PresignGet generates a deterministic HMAC-SHA256 presigned GET URL for downloading an object.
func (s *MemoryStore) PresignGet(ctx context.Context, key string, ttl time.Duration) (PresignedURL, error) {
	return presignGet(ctx, s.baseURL, s.signingSecret, s.now, key, ttl)
}

// PresignGetWithOptions generates a deterministic HMAC-SHA256 presigned GET URL with
// optional signed RFC 5987 response-content-disposition and response-content-type overrides.
func (s *MemoryStore) PresignGetWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignOptions) (PresignedURL, error) {
	return presignGetWithOptions(ctx, s.baseURL, s.signingSecret, s.now, key, ttl, opts)
}

// PresignPut generates a deterministic HMAC-SHA256 presigned PUT URL bound to key, contentType, and expiration.
func (s *MemoryStore) PresignPut(ctx context.Context, key, contentType string, ttl time.Duration) (PresignedURL, error) {
	return presignPut(ctx, s.baseURL, s.signingSecret, s.now, key, contentType, ttl)
}

// VerifyPresignedURL validates the base URL origin, object key, expiration timestamp,
// optional response header overrides, and constant-time HMAC-SHA256 signature of a presigned URL.
func (s *MemoryStore) VerifyPresignedURL(rawURL, method string, now time.Time) error {
	return verifyPresignedURL(s.baseURL, s.signingSecret, rawURL, method, now)
}

func cloneMetadata(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneObjectMeta(meta ObjectMeta) ObjectMeta {
	meta.Metadata = cloneMetadata(meta.Metadata)
	return meta
}
