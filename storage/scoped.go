// SPDX-License-Identifier: MIT

package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"strings"
	"time"
)

const (
	defaultPublicPrefix          = "public/"
	defaultPrivatePrefix         = "private/"
	defaultPrivateCacheControl   = "private, no-store"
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
	// ErrNilStore is returned when NewScopedStore receives a nil public or private Store,
	// or when a method is invoked on a nil or uninitialized ScopedStore.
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
// A nil or uninitialized ScopedStore fails closed with ErrNilStore.
func (s *ScopedStore) ScopeForKey(key string) (Scope, error) {
	if s == nil || s.publicStore == nil || s.privateStore == nil || s.publicPrefix == "" || s.privatePrefix == "" {
		return "", ErrNilStore
	}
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

func (s *ScopedStore) resolveScopeAndStore(key string) (Scope, Store, error) {
	scope, err := s.ScopeForKey(key)
	if err != nil {
		return "", nil, err
	}
	if scope == ScopePublic {
		return scope, s.publicStore, nil
	}
	return scope, s.privateStore, nil
}

func (s *ScopedStore) resolveStore(key string) (Store, error) {
	_, store, err := s.resolveScopeAndStore(key)
	return store, err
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

func presignedRequestFromBridge(u PresignedURL, headers map[string]string, err error) (PresignedRequest, error) {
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

// PresignGetWithOptions validates the key scope and TTL and delegates presigned GET URL creation
// with response header overrides to the matching Store when it implements OptionPresignGetter,
// or returns ErrUnsupportedOperation otherwise.
func (s *ScopedStore) PresignGetWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignOptions) (PresignedURL, error) {
	if err := ctx.Err(); err != nil {
		return PresignedURL{}, err
	}
	target, err := s.resolveStore(key)
	if err != nil {
		return PresignedURL{}, err
	}
	if ttl <= 0 {
		return PresignedURL{}, ErrInvalidExpiry
	}
	getter, ok := target.(OptionPresignGetter)
	if !ok {
		return PresignedURL{}, ErrUnsupportedOperation
	}
	return getter.PresignGetWithOptions(ctx, key, ttl, opts)
}

// PresignPutWithLength validates the key scope and TTL and delegates Content-Length-bound presigned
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
	if ttl <= 0 {
		return PresignedRequest{}, ErrInvalidExpiry
	}
	if putter, ok := target.(LengthPresignPutter); ok {
		return putter.PresignPutWithLength(ctx, key, contentType, contentLength, ttl)
	}
	if bridge, ok := target.(rawLengthPresignPutter); ok {
		return presignedRequestFromBridge(bridge.PresignPutLengthRequest(ctx, key, contentType, contentLength, ttl))
	}
	return PresignedRequest{}, ErrUnsupportedOperation
}

// PresignPutWithOptions validates the key scope, TTL, and CacheControl header and delegates
// option-configured presigned PUT request creation to the matching Store when it implements
// OptionPresignPutter (or the compatible structural bridge for optional submodules), or returns
// ErrUnsupportedOperation.
func (s *ScopedStore) PresignPutWithOptions(ctx context.Context, key string, ttl time.Duration, opts PresignPutOptions) (PresignedRequest, error) {
	if err := ctx.Err(); err != nil {
		return PresignedRequest{}, err
	}
	target, err := s.resolveStore(key)
	if err != nil {
		return PresignedRequest{}, err
	}
	if ttl <= 0 {
		return PresignedRequest{}, ErrInvalidExpiry
	}
	if _, err := validateCacheControl(opts.CacheControl); err != nil {
		return PresignedRequest{}, err
	}
	if putter, ok := target.(OptionPresignPutter); ok {
		return putter.PresignPutWithOptions(ctx, key, ttl, opts)
	}
	if bridge, ok := target.(rawOptionPresignPutter); ok {
		return presignedRequestFromBridge(bridge.PresignPutOptionRequest(
			ctx, key, opts.ContentType, opts.ContentLength, opts.CacheControl, opts.OmitContentLengthHeader, ttl,
		))
	}
	return PresignedRequest{}, ErrUnsupportedOperation
}

type presignPostSupportChecker interface {
	SupportsPresignPost() bool
}

func storeSupportsPresignPost(store Store) bool {
	if store == nil {
		return false
	}
	if checker, ok := store.(presignPostSupportChecker); ok && !checker.SupportsPresignPost() {
		return false
	}
	if _, ok := store.(PostPresigner); ok {
		return true
	}
	_, ok := store.(rawPostPresigner)
	return ok
}

// SupportsPresignPost reports whether both backing stores support policy-constrained
// HTTP POST upload forms via PresignPost. For each backing store it checks an optional
// SupportsPresignPost() bool capability method first (for example storage/s3.Store
// returning false on Cloudflare R2) before verifying PostPresigner support. Returns
// false on a nil receiver or when either backing store lacks POST policy support.
func (s *ScopedStore) SupportsPresignPost() bool {
	if s == nil {
		return false
	}
	return storeSupportsPresignPost(s.publicStore) && storeSupportsPresignPost(s.privateStore)
}

// PresignPost validates the key scope and TTL and delegates policy-constrained presigned POST form
// creation to the matching Store when it supports POST policies (failing closed with
// ErrUnsupportedOperation when the backing Store reports SupportsPresignPost() == false, such as
// Cloudflare R2, or does not implement PostPresigner / the compatible structural bridge).
func (s *ScopedStore) PresignPost(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (PresignedPost, error) {
	if err := ctx.Err(); err != nil {
		return PresignedPost{}, err
	}
	target, err := s.resolveStore(key)
	if err != nil {
		return PresignedPost{}, err
	}
	if ttl <= 0 {
		return PresignedPost{}, ErrInvalidExpiry
	}
	if checker, ok := target.(presignPostSupportChecker); ok && !checker.SupportsPresignPost() {
		return PresignedPost{}, ErrUnsupportedOperation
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
