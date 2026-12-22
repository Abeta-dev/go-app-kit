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
	"io"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	defaultPublicPrefix        = "public/"
	defaultPrivatePrefix       = "private/"
	defaultPrivateCacheControl = "private, no-store"
	defaultCleanupTimeout      = 5 * time.Second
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
	publicStore   Store
	privateStore  Store
	publicPrefix  string
	privatePrefix string
	publicBaseURL string
}

var _ Store = (*ScopedStore)(nil)

// NewScopedStore constructs a dual-scope isolation router backed by publicStore and privateStore.
// By default, keys starting with "public/" route to publicStore and keys starting with "private/"
// route to privateStore; all other keys are rejected with ErrScopeViolation.
func NewScopedStore(publicStore, privateStore Store, opts ...ScopedOption) (*ScopedStore, error) {
	if publicStore == nil || privateStore == nil {
		return nil, ErrNilStore
	}

	s := &ScopedStore{
		publicStore:   publicStore,
		privateStore:  privateStore,
		publicPrefix:  defaultPublicPrefix,
		privatePrefix: defaultPrivatePrefix,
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
		if limit := provider.MaxObjectBytes(); limit > 0 {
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

func dstDefaultCacheControl(dstStore Store) string {
	if provider, ok := dstStore.(DefaultCacheControlProvider); ok {
		return provider.DefaultCacheControl()
	}
	return ""
}

func desiredCrossScopeCacheControl(dstScope Scope, dstStore Store) string {
	if cc := dstDefaultCacheControl(dstStore); cc != "" {
		return cc
	}
	if dstScope == ScopePrivate {
		return defaultPrivateCacheControl
	}
	return ""
}

func canAttemptServerSideCopy(dstScope Scope, srcStore, dstStore Store) bool {
	if sameStore(srcStore, dstStore) {
		_, ok := srcStore.(Copier)
		return ok
	}
	if dstScope == ScopePrivate && dstDefaultCacheControl(dstStore) == "" {
		return false
	}
	cbc, ok := dstStore.(CrossBucketCopier)
	return ok && cbc.CanCopyFrom(srcStore)
}

func buildServerSideCopyFn(
	srcScope, dstScope Scope,
	srcStore, dstStore Store,
	srcMeta ObjectMeta,
	srcKey, dstKey string,
) func(context.Context) error {
	if sameStore(srcStore, dstStore) {
		if srcScope != dstScope {
			desiredCC := desiredCrossScopeCacheControl(dstScope, dstStore)
			if srcMeta.CacheControl != desiredCC {
				optCopier, ok := srcStore.(OptionCopier)
				if !ok {
					return nil
				}
				opts := CopyOptions{CacheControl: desiredCC}
				if desiredCC == "" {
					opts = CopyOptions{
						ContentType:     srcMeta.ContentType,
						Metadata:        srcMeta.Metadata,
						ReplaceMetadata: true,
					}
				}
				return func(c context.Context) error { return optCopier.CopyWithOptions(c, srcKey, dstKey, opts) }
			}
		}
		copier := srcStore.(Copier)
		return func(c context.Context) error { return copier.Copy(c, srcKey, dstKey) }
	}
	cbc := dstStore.(CrossBucketCopier)
	return func(c context.Context) error { return cbc.CopyFromStore(c, srcStore, srcKey, dstKey) }
}

func (s *ScopedStore) tryPromoteServerSide(
	ctx context.Context,
	srcScope, dstScope Scope,
	srcStore, dstStore Store,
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

	copyFn := buildServerSideCopyFn(srcScope, dstScope, srcStore, dstStore, srcMeta, srcKey, dstKey)
	if copyFn == nil {
		return ObjectInfo{}, false, nil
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

func resolvePromoteCacheControl(srcScope, dstScope Scope, dstStore Store, srcCacheControl string) string {
	if srcScope == dstScope {
		return srcCacheControl
	}
	if dstDefaultCacheControl(dstStore) != "" {
		return ""
	}
	if dstScope == ScopePrivate {
		return defaultPrivateCacheControl
	}
	return ""
}

// Promote safely promotes a staged object at srcKey to dstKey (within or across scopes).
// Both keys are validated via ValidateKey and scope prefix rules; if expectedSHA256 is non-empty,
// the payload's actual SHA-256 hex digest is verified in constant time before writing to dstKey
// (returning ErrChecksumMismatch on mismatch). When srcKey and dstKey share the same backing
// Store implementing Copier, or when the destination Store implements CrossBucketCopier and
// reports CanCopyFrom(srcStore), Promote enforces MaxObjectBytes via Head and performs a
// zero-RAM server-side copy (gating expectedSHA256 trust behind VerifiedSHA256Store so mutable
// client-supplied metadata like S3 x-amz-meta-sha256 can never bypass digest verification, and
// preventing cross-scope Cache-Control leaks by defaulting unset private destinations to
// "private, no-store" and clearing private headers on public promotions); otherwise it falls back
// to bounded streaming copy with the same cross-scope Cache-Control boundary rules. Once dstKey
// is durably written, srcKey is deleted.
func (s *ScopedStore) Promote(ctx context.Context, srcKey, dstKey, expectedSHA256 string) (ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return ObjectInfo{}, err
	}

	srcScope, srcStore, err := s.resolveScopeAndStore(srcKey)
	if err != nil {
		return ObjectInfo{}, err
	}
	dstScope, dstStore, err := s.resolveScopeAndStore(dstKey)
	if err != nil {
		return ObjectInfo{}, err
	}
	if srcKey == dstKey {
		return ObjectInfo{}, ErrInvalidKey
	}

	if canAttemptServerSideCopy(dstScope, srcStore, dstStore) {
		info, handled, copyErr := s.tryPromoteServerSide(ctx, srcScope, dstScope, srcStore, dstStore, srcKey, dstKey, expectedSHA256)
		if handled {
			return info, copyErr
		}
	}

	rc, srcMeta, err := srcStore.Get(ctx, srcKey)
	if err != nil {
		return ObjectInfo{}, err
	}
	maxBytes := inferStoreMaxObjectBytes(dstStore)
	data, readErr := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	_ = rc.Close()
	if readErr != nil {
		return ObjectInfo{}, readErr
	}
	if int64(len(data)) > maxBytes {
		return ObjectInfo{}, ErrObjectTooLarge
	}

	if expectedSHA256 != "" {
		expected := strings.ToLower(strings.TrimSpace(expectedSHA256))
		sum := sha256.Sum256(data)
		actualHex := hex.EncodeToString(sum[:])
		if !hmac.Equal([]byte(actualHex), []byte(expected)) {
			return ObjectInfo{}, ErrChecksumMismatch
		}
	}

	dstMeta, err := dstStore.Put(ctx, PutInput{
		Key:          dstKey,
		ContentType:  srcMeta.ContentType,
		CacheControl: resolvePromoteCacheControl(srcScope, dstScope, dstStore, srcMeta.CacheControl),
		Body:         bytes.NewReader(data),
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

// PresignGetWithOptions generates an HMAC-SHA256 signed presigned GET URL with optional
// sanitized Content-Disposition ("attachment; filename=\"...\"") and response-content-type
// query parameters cryptographically bound inside the canonical signature.
//
// URLs returned by PresignGetWithOptions are verifiable via VerifyPresignedURL as well as
// (*MemoryStore).VerifyPresignedURL and (*LocalStore).VerifyPresignedURL.
func PresignGetWithOptions(baseURL, key string, expiry time.Duration, secret []byte, opts PresignOptions) (string, error) {
	validatedBaseURL, err := validateBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	if expiry <= 0 {
		return "", ErrInvalidExpiry
	}
	if len(secret) == 0 {
		return "", ErrEmptySigningSecret
	}

	disposition := buildContentDisposition(opts.Filename, opts.Attachment)
	responseCT := sanitizeHeaderValue(opts.ContentType)

	expiresAt := time.Now().UTC().Add(expiry)
	expiresUnix := strconv.FormatInt(expiresAt.Unix(), 10)
	sig := computeHMACSignatureWithResponseOpts(
		secret,
		http.MethodGet,
		key,
		"",
		expiresUnix,
		disposition,
		responseCT,
	)

	q := url.Values{}
	q.Set("expires", expiresUnix)
	if disposition != "" {
		q.Set("response-content-disposition", disposition)
	}
	if responseCT != "" {
		q.Set("response-content-type", responseCT)
	}
	q.Set("sig", sig)

	return fmt.Sprintf("%s/%s?%s", validatedBaseURL, escapeKeyPath(key), q.Encode()), nil
}

func buildContentDisposition(filename string, attachment bool) string {
	cleanName := sanitizeDispositionFilename(filename)
	if attachment {
		if cleanName != "" {
			return fmt.Sprintf("attachment; filename=%q", cleanName)
		}
		return "attachment"
	}
	if cleanName != "" {
		return fmt.Sprintf("inline; filename=%q", cleanName)
	}
	return ""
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
