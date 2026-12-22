// SPDX-License-Identifier: MIT

package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
	"github.com/minio/minio-go/v7"
)

const (
	defaultMaxObjectBytes      int64 = 64 * 1024 * 1024 // 64 MiB
	defaultSpoolThresholdBytes int64 = 4 * 1024 * 1024  // 4 MiB in-memory threshold before 0600 temp-file spill
	sha256MetaKey                    = "sha256"
)

var (
	// ErrNilClient is returned when NewStore or NewScopedStore receives a nil *minio.Client.
	ErrNilClient = errors.New("storage/s3: minio client must not be nil")
	// ErrEmptyBucket is returned when a bucket name is empty or whitespace.
	ErrEmptyBucket = errors.New("storage/s3: bucket name must not be empty")
	// ErrInvalidEndpoint is returned when ClientConfig.Endpoint is not a valid host or host:port.
	ErrInvalidEndpoint = errors.New("storage/s3: invalid endpoint (expected host or host:port without scheme or path)")
	// ErrEmptyCredentials is returned when static access or secret credentials are missing.
	ErrEmptyCredentials = errors.New("storage/s3: access key and secret key must not be empty")
	// ErrInvalidKeyPrefix is returned when WithKeyPrefix receives an invalid prefix.
	ErrInvalidKeyPrefix = errors.New("storage/s3: invalid key prefix")
	// ErrInvalidContentLength is returned when PresignPutWithLength or PresignPost receives invalid bounds.
	ErrInvalidContentLength = errors.New("storage/s3: invalid content length bounds")
	// ErrInvalidMetadata is returned when Put receives malformed, duplicate, reserved, or header-injecting metadata.
	ErrInvalidMetadata = errors.New("storage/s3: invalid or reserved object metadata")
	// ErrInvalidCacheControl is returned when a CacheControl header value exceeds 1024 bytes
	// or contains bytes outside RFC 9111 printable US-ASCII (0x20..0x7e).
	//
	// Note: while storage/s3/go.mod pins github.com/abeta-dev/go-app-kit v0.18.0, this sentinel
	// is a distinct error value from storage.ErrInvalidCacheControl (introduced in v0.19.0);
	// it will be aliased directly to storage.ErrInvalidCacheControl once storage/s3/go.mod
	// advances to v0.19.0.
	ErrInvalidCacheControl = errors.New("storage/s3: invalid cache-control header")
	// ErrIncompatibleStore is returned by CopyFromStore when the source Store is not a compatible *s3.Store
	// backed by the same S3 client.
	ErrIncompatibleStore = errors.New("storage/s3: incompatible source store for server-side copy")
	// ErrBucketNotFound is returned by Ping when the configured bucket does not exist.
	ErrBucketNotFound = errors.New("storage/s3: bucket does not exist")
)

// PutOptions configures optional S3 object headers beyond storage.PutInput.
type PutOptions struct {
	CacheControl string
}

// CopyOptions configures optional HTTP header and user-metadata replacement for
// server-side S3 CopyObject operations.
type CopyOptions struct {
	ContentType     string
	CacheControl    string
	Metadata        map[string]string
	ReplaceMetadata bool
}

type spoolFile interface {
	io.ReadWriteSeeker
	io.Closer
	Name() string
}

func defaultCreateTemp(dir, pattern string) (spoolFile, error) {
	return os.CreateTemp(dir, pattern)
}

// Option configures a Store instance.
type Option func(*Store) error

// WithMaxObjectBytes sets the maximum allowed object size in bytes for Put and presign bounds.
func WithMaxObjectBytes(limit int64) Option {
	return func(s *Store) error {
		if limit <= 0 || limit == math.MaxInt64 {
			return storage.ErrObjectTooLarge
		}
		s.maxObjectBytes = limit
		return nil
	}
}

// WithKeyPrefix namespaces every object stored in the bucket under prefix (e.g., "tenants/abeta/").
func WithKeyPrefix(prefix string) Option {
	return func(s *Store) error {
		trimmed := strings.TrimRight(strings.TrimSpace(prefix), "/")
		if err := storage.ValidateKey(trimmed); err != nil {
			return ErrInvalidKeyPrefix
		}
		s.keyPrefix = trimmed + "/"
		return nil
	}
}

// WithClock configures a deterministic clock source for ObjectMeta.CreatedAt and presign
// ExpiresAt metadata. Note that minio-go always stamps SigV4 X-Amz-Date using wall-clock
// time.Now().UTC(); leave WithClock unset in production so ExpiresAt and POST policy
// expirations stay aligned with SigV4 signing timestamps.
func WithClock(nowFn func() time.Time) Option {
	return func(s *Store) error {
		if nowFn != nil {
			s.now = nowFn
		}
		return nil
	}
}

// WithDefaultCacheControl configures a default Cache-Control HTTP header applied to Put
// and server-side Copy operations when the caller does not specify an explicit CacheControl.
func WithDefaultCacheControl(cacheControl string) Option {
	return func(s *Store) error {
		validated, err := validateCacheControl(cacheControl)
		if err != nil {
			return err
		}
		s.defaultCacheControl = validated
		return nil
	}
}

// WithIdempotentDelete configures Delete to perform a single S3 RemoveObject RPC without a
// preceding StatObject existence check. Defaults to false so missing keys return
// storage.ErrObjectNotFound in compliance with the storage.Store contract suite.
func WithIdempotentDelete(enabled bool) Option {
	return func(s *Store) error {
		s.idempotentDelete = enabled
		return nil
	}
}

// WithPresignURLRewriter configures an optional URL rewriter applied to presigned
// GET, PUT, and POST URLs generated by this Store (for example, rewriting an internal
// container endpoint to a local reverse-proxy origin while preserving SigV4 query
// parameters). The rewriter receives a shallow copy of the generated *url.URL; returning
// an empty or whitespace-only string falls back to the original URL.
func WithPresignURLRewriter(fn func(*url.URL) string) Option {
	return func(s *Store) error {
		s.presignURLRewriter = fn
		return nil
	}
}

// Store implements storage.Store, storage.Copier, storage.CrossBucketCopier, and
// storage.DefaultCacheControlProvider backed by an S3-compatible bucket (AWS S3,
// Cloudflare R2, or MinIO).
//
// Store intentionally does NOT implement storage.VerifiedSHA256Store because S3 user
// metadata (x-amz-meta-sha256) can be attached by direct presigned PUT uploaders without
// server-side payload verification; storage.ScopedStore.Promote therefore falls back to
// bounded streaming SHA-256 verification whenever expectedSHA256 is non-empty.
type Store struct {
	api                 objectAPI
	bucket              string
	keyPrefix           string
	maxObjectBytes      int64
	spoolThreshold      int64
	partSize            uint64
	defaultCacheControl string
	idempotentDelete    bool
	presignURLRewriter  func(*url.URL) string
	now                 func() time.Time
	createTemp          func(dir, pattern string) (spoolFile, error)
}

var (
	_ storage.Store  = (*Store)(nil)
	_ storage.Copier = (*Store)(nil)
)

// NewStore creates an S3-compatible Store bound to bucket using client.
func NewStore(client *minio.Client, bucket string, opts ...Option) (*Store, error) {
	if client == nil {
		return nil, ErrNilClient
	}
	return newStoreWithAPI(minioAPI{client: client}, bucket, opts...)
}

func newStoreWithAPI(api objectAPI, bucket string, opts ...Option) (*Store, error) {
	trimmedBucket := strings.TrimSpace(bucket)
	if trimmedBucket == "" {
		return nil, ErrEmptyBucket
	}

	s := &Store{
		api:            api,
		bucket:         trimmedBucket,
		maxObjectBytes: defaultMaxObjectBytes,
		spoolThreshold: defaultSpoolThresholdBytes,
		now:            time.Now,
		createTemp:     defaultCreateTemp,
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(s); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// MaxObjectBytes returns the configured maximum object size limit in bytes.
// It satisfies storage's optional MaxObjectBytes() capability interface so
// storage.ScopedStore.Promote enforces this store's configured limit.
func (s *Store) MaxObjectBytes() int64 {
	return s.maxObjectBytes
}

// DefaultCacheControl returns the configured default Cache-Control HTTP header
// (or "" when unset). It satisfies storage.DefaultCacheControlProvider on
// go-app-kit >= v0.19.0 so ScopedStore.Promote streaming fallbacks apply the
// destination scope default instead of leaking source Cache-Control headers.
func (s *Store) DefaultCacheControl() string {
	return s.defaultCacheControl
}

// SupportsPresignPost reports whether the Store's configured S3 endpoint supports
// SigV4 presigned POST policies. Returns false for Cloudflare R2 endpoints
// (*.r2.cloudflarestorage.com), where callers should use PresignPutWithOptions or
// PresignPutWithLength instead, and true for AWS S3, MinIO, and other S3 endpoints.
func (s *Store) SupportsPresignPost() bool {
	u := s.api.EndpointURL()
	if u == nil {
		return true
	}
	return !IsR2Endpoint(u.Host)
}

// Ping verifies that the S3 endpoint is reachable and that the configured bucket exists.
// Returns ErrBucketNotFound when the bucket does not exist, or the underlying transport
// or authorization error when the endpoint cannot be reached.
func (s *Store) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	exists, err := s.api.BucketExists(ctx, s.bucket)
	if err != nil {
		return err
	}
	if !exists {
		return ErrBucketNotFound
	}
	return nil
}

// EnsureBucket ensures that the configured bucket exists, creating it if missing.
// Concurrent bucket-creation races returning S3's BucketAlreadyOwnedByYou are treated
// as idempotent success, while foreign-owned bucket collisions (BucketAlreadyExists)
// and transport or IAM errors are returned to the caller.
func (s *Store) EnsureBucket(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	exists, err := s.api.BucketExists(ctx, s.bucket)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	if err := s.api.MakeBucket(ctx, s.bucket, minio.MakeBucketOptions{}); err != nil {
		if minio.ToErrorResponse(err).Code == "BucketAlreadyOwnedByYou" {
			return nil
		}
		return err
	}
	return nil
}

func (s *Store) fullKey(key string) string {
	if s.keyPrefix == "" {
		return key
	}
	return s.keyPrefix + key
}

func mapS3Error(err error) error {
	if err == nil {
		return nil
	}
	resp := minio.ToErrorResponse(err)
	switch resp.Code {
	case "NoSuchKey", "NotFound", "NoSuchObject":
		return storage.ErrObjectNotFound
	case "":
		if resp.StatusCode == http.StatusNotFound {
			return storage.ErrObjectNotFound
		}
	}
	return err
}

func extractMetadata(raw map[string]string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		lk := strings.ToLower(k)
		lk = strings.TrimPrefix(lk, "x-amz-meta-")
		// Never surface or trust mutable client-supplied x-amz-meta-sha256 metadata.
		if lk == sha256MetaKey {
			continue
		}
		out[lk] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// parseServerVerifiedSHA256 decodes a single-part server-verified S3 x-amz-checksum-sha256
// digest (base64-encoded 32-byte SHA-256) to lowercase hex. Multipart composite checksums
// ("<base64>-<partCount>") and malformed values return "" so callers never trust an
// unverified or non-whole-object digest.
func parseServerVerifiedSHA256(info minio.ObjectInfo) string {
	raw := strings.TrimSpace(info.ChecksumSHA256)
	if raw == "" || strings.Contains(raw, "-") {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(decoded) != sha256.Size {
		return ""
	}
	return hex.EncodeToString(decoded)
}

type cacheControlReader interface {
	CacheControlValue() string
}

type cacheControlWriter interface {
	SetCacheControl(string)
}

func readInputCacheControl(in any) string {
	if r, ok := in.(cacheControlReader); ok {
		return r.CacheControlValue()
	}
	return ""
}

func applyMetaCacheControl(meta any, cacheControl string) {
	if cacheControl == "" {
		return
	}
	if w, ok := meta.(cacheControlWriter); ok {
		w.SetCacheControl(cacheControl)
	}
}

func extractCacheControl(info minio.ObjectInfo) string {
	cc := strings.TrimSpace(info.Metadata.Get("Cache-Control"))
	if cc == "" && info.Headers != nil {
		cc = strings.TrimSpace(info.Headers.Get("Cache-Control"))
	}
	return cc
}

func objectInfoToMeta(callerKey string, info minio.ObjectInfo) storage.ObjectMeta {
	out := storage.ObjectMeta{
		Key:         callerKey,
		ContentType: info.ContentType,
		SizeBytes:   info.Size,
		SHA256Hex:   parseServerVerifiedSHA256(info),
		CreatedAt:   info.LastModified.UTC(),
		Metadata:    extractMetadata(info.UserMetadata),
	}
	applyMetaCacheControl(&out, extractCacheControl(info))
	return out
}

type preparedBody struct {
	reader  io.Reader
	size    int64
	shaHex  string
	cleanup func()
}

func (s *Store) prepareUploadBody(body io.Reader) (preparedBody, error) {
	if body == nil {
		sum := sha256.Sum256(nil)
		return preparedBody{
			reader:  bytes.NewReader(nil),
			shaHex:  hex.EncodeToString(sum[:]),
			cleanup: func() {},
		}, nil
	}
	if rs, ok := body.(io.ReadSeeker); ok {
		return s.prepareSeekableBody(rs)
	}
	return s.spoolReader(body)
}

func (s *Store) prepareSeekableBody(rs io.ReadSeeker) (preparedBody, error) {
	startPos, err := rs.Seek(0, io.SeekCurrent)
	if err != nil {
		return preparedBody{}, err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(rs, s.maxObjectBytes+1))
	if err != nil {
		return preparedBody{}, err
	}
	if n > s.maxObjectBytes {
		return preparedBody{}, storage.ErrObjectTooLarge
	}
	if _, err := rs.Seek(startPos, io.SeekStart); err != nil {
		return preparedBody{}, err
	}
	return preparedBody{
		reader:  rs,
		size:    n,
		shaHex:  hex.EncodeToString(h.Sum(nil)),
		cleanup: func() {},
	}, nil
}

func (s *Store) spoolReader(body io.Reader) (preparedBody, error) {
	h := sha256.New()
	limit := s.maxObjectBytes
	threshold := min(s.spoolThreshold, limit)

	var mem bytes.Buffer
	n, err := io.Copy(io.MultiWriter(&mem, h), io.LimitReader(body, threshold+1))
	if err != nil {
		return preparedBody{}, err
	}
	if n > limit {
		return preparedBody{}, storage.ErrObjectTooLarge
	}
	if n <= threshold {
		return preparedBody{
			reader:  bytes.NewReader(mem.Bytes()),
			size:    n,
			shaHex:  hex.EncodeToString(h.Sum(nil)),
			cleanup: func() {},
		}, nil
	}

	f, err := s.createTemp("", "abeta-s3-put-*")
	if err != nil {
		return preparedBody{}, err
	}
	cleanup := func() {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
	}
	if _, err := f.Write(mem.Bytes()); err != nil {
		cleanup()
		return preparedBody{}, err
	}
	mem.Reset()

	more, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, limit-n+1))
	if err != nil {
		cleanup()
		return preparedBody{}, err
	}
	total := n + more
	if total > limit {
		cleanup()
		return preparedBody{}, storage.ErrObjectTooLarge
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return preparedBody{}, err
	}
	return preparedBody{
		reader:  f,
		size:    total,
		shaHex:  hex.EncodeToString(h.Sum(nil)),
		cleanup: cleanup,
	}, nil
}

// Put validates the key, content type, Cache-Control, and metadata, enforces maxObjectBytes,
// computes SHA-256 without buffering seekable payloads (and spilling large non-seekable streams
// to an owner-only 0600 temp file), and uploads the object to the configured S3 bucket.
func (s *Store) Put(ctx context.Context, in storage.PutInput) (storage.ObjectMeta, error) {
	return s.PutWithOptions(ctx, in, PutOptions{})
}

func resolvePutCacheControl(optsCC string, in any, defaultCC string) (string, error) {
	cc, err := validateCacheControl(optsCC)
	if err != nil {
		return "", err
	}
	if cc != "" {
		return cc, nil
	}
	cc, err = validateCacheControl(readInputCacheControl(in))
	if err != nil {
		return "", err
	}
	if cc != "" {
		return cc, nil
	}
	return defaultCC, nil
}

// PutWithOptions uploads an object like Put while allowing an explicit PutOptions.CacheControl
// override (falling back to in.CacheControl when linked with go-app-kit >= v0.19.0, and then
// to WithDefaultCacheControl).
func (s *Store) PutWithOptions(ctx context.Context, in storage.PutInput, opts PutOptions) (storage.ObjectMeta, error) {
	if err := ctx.Err(); err != nil {
		return storage.ObjectMeta{}, err
	}
	if err := storage.ValidateKey(in.Key); err != nil {
		return storage.ObjectMeta{}, err
	}
	contentType, err := validateContentType(in.ContentType)
	if err != nil {
		return storage.ObjectMeta{}, err
	}
	cacheControl, err := resolvePutCacheControl(opts.CacheControl, in, s.defaultCacheControl)
	if err != nil {
		return storage.ObjectMeta{}, err
	}
	cleanMeta, err := sanitizeUserMetadata(in.Metadata)
	if err != nil {
		return storage.ObjectMeta{}, err
	}

	prep, err := s.prepareUploadBody(in.Body)
	if err != nil {
		return storage.ObjectMeta{}, err
	}
	defer prep.cleanup()

	objectKey := s.fullKey(in.Key)
	_, err = s.api.PutObject(ctx, s.bucket, objectKey, prep.reader, prep.size, minio.PutObjectOptions{
		ContentType:  contentType,
		CacheControl: cacheControl,
		UserMetadata: cleanMeta,
		PartSize:     s.partSize,
	})
	if err != nil {
		return storage.ObjectMeta{}, mapS3Error(err)
	}

	out := storage.ObjectMeta{
		Key:         in.Key,
		ContentType: contentType,
		SizeBytes:   prep.size,
		SHA256Hex:   prep.shaHex,
		CreatedAt:   s.now().UTC(),
		Metadata:    cleanMeta,
	}
	applyMetaCacheControl(&out, cacheControl)
	return out, nil
}

// Get retrieves an object stream and metadata from S3. Missing objects return storage.ErrObjectNotFound.
func (s *Store) Get(ctx context.Context, key string) (io.ReadCloser, storage.ObjectMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, storage.ObjectMeta{}, err
	}
	if err := storage.ValidateKey(key); err != nil {
		return nil, storage.ObjectMeta{}, err
	}

	obj, err := s.api.GetObject(ctx, s.bucket, s.fullKey(key), minio.GetObjectOptions{})
	if err != nil {
		return nil, storage.ObjectMeta{}, mapS3Error(err)
	}
	info, err := obj.Stat()
	if err != nil {
		_ = obj.Close()
		return nil, storage.ObjectMeta{}, mapS3Error(err)
	}
	return obj, objectInfoToMeta(key, info), nil
}

// Head returns object metadata without downloading the payload body.
func (s *Store) Head(ctx context.Context, key string) (storage.ObjectMeta, error) {
	if err := ctx.Err(); err != nil {
		return storage.ObjectMeta{}, err
	}
	if err := storage.ValidateKey(key); err != nil {
		return storage.ObjectMeta{}, err
	}

	info, err := s.api.StatObject(ctx, s.bucket, s.fullKey(key), minio.StatObjectOptions{})
	if err != nil {
		return storage.ObjectMeta{}, mapS3Error(err)
	}
	return objectInfoToMeta(key, info), nil
}

// Delete removes an object from S3. By default, Delete performs two round-trips
// (StatObject followed by RemoveObject) so missing objects reliably return
// storage.ErrObjectNotFound. Enable WithIdempotentDelete(true) for a single-RPC
// idempotent RemoveObject without a preceding StatObject.
func (s *Store) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := storage.ValidateKey(key); err != nil {
		return err
	}

	objectKey := s.fullKey(key)
	if !s.idempotentDelete {
		if _, err := s.api.StatObject(ctx, s.bucket, objectKey, minio.StatObjectOptions{}); err != nil {
			return mapS3Error(err)
		}
	}
	err := mapS3Error(s.api.RemoveObject(ctx, s.bucket, objectKey, minio.RemoveObjectOptions{}))
	if s.idempotentDelete && errors.Is(err, storage.ErrObjectNotFound) {
		return nil
	}
	return err
}

func sameObjectAPI(a, b objectAPI) bool {
	if a == nil || b == nil {
		return false
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb || !ta.Comparable() {
		return false
	}
	return a == b
}

// CanCopyFrom reports whether this Store can execute a zero-RAM server-side S3 CopyObject
// from src (true when src is a non-nil *Store backed by the same underlying S3 client).
// Together with CopyFromStore, it satisfies storage.CrossBucketCopier on go-app-kit >= v0.19.0.
func (s *Store) CanCopyFrom(src storage.Store) bool {
	other, ok := src.(*Store)
	if !ok || other == nil {
		return false
	}
	return sameObjectAPI(s.api, other.api)
}

// CopyFromStore performs a zero-RAM server-side S3 CopyObject of srcKey from src into dstKey
// on this Store (supporting cross-bucket and cross-prefix promotion on the same S3 client).
// If this Store has WithDefaultCacheControl configured, it applies that Cache-Control header
// via ReplaceMetadata while preserving source Content-Type and sanitized user metadata.
func (s *Store) CopyFromStore(ctx context.Context, src storage.Store, srcKey, dstKey string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	other, ok := src.(*Store)
	if !ok || other == nil || !sameObjectAPI(s.api, other.api) {
		return ErrIncompatibleStore
	}
	if err := storage.ValidateKey(srcKey); err != nil {
		return err
	}
	if err := storage.ValidateKey(dstKey); err != nil {
		return err
	}
	srcFullKey := other.fullKey(srcKey)
	if other.bucket == s.bucket && srcFullKey == s.fullKey(dstKey) {
		return storage.ErrInvalidKey
	}
	return s.copyObject(ctx, other.bucket, srcFullKey, dstKey, CopyOptions{})
}

// Copy performs a zero-RAM server-side S3 CopyObject within the configured bucket.
// Existing user metadata is preserved on the destination object.
// Note that S3's single-request CopyObject API is capped at 5 GiB per object.
func (s *Store) Copy(ctx context.Context, srcKey, dstKey string) error {
	return s.CopyWithOptions(ctx, srcKey, dstKey, CopyOptions{})
}

// CopyWithOptions performs a zero-RAM server-side S3 CopyObject within the configured bucket
// with optional Content-Type, Cache-Control, and user-metadata replacement.
func (s *Store) CopyWithOptions(ctx context.Context, srcKey, dstKey string, opts CopyOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := storage.ValidateKey(srcKey); err != nil {
		return err
	}
	if err := storage.ValidateKey(dstKey); err != nil {
		return err
	}
	if srcKey == dstKey {
		return storage.ErrInvalidKey
	}
	return s.copyObject(ctx, s.bucket, s.fullKey(srcKey), dstKey, opts)
}

// CopyFrom performs a zero-RAM server-side S3 CopyObject from srcBucket/srcKey into dstKey
// on this Store's bucket (applying this Store's key prefix to dstKey) with optional metadata
// and Cache-Control replacement.
func (s *Store) CopyFrom(ctx context.Context, srcBucket, srcKey, dstKey string, opts CopyOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trimmedSrcBucket := strings.TrimSpace(srcBucket)
	if trimmedSrcBucket == "" {
		return ErrEmptyBucket
	}
	if err := storage.ValidateKey(srcKey); err != nil {
		return err
	}
	if err := storage.ValidateKey(dstKey); err != nil {
		return err
	}
	if trimmedSrcBucket == s.bucket && srcKey == s.fullKey(dstKey) {
		return storage.ErrInvalidKey
	}
	return s.copyObject(ctx, trimmedSrcBucket, srcKey, dstKey, opts)
}

func (s *Store) copyObject(ctx context.Context, srcBucket, srcFullKey, dstKey string, opts CopyOptions) error {
	contentType := ""
	if opts.ContentType != "" {
		ct, err := validateContentType(opts.ContentType)
		if err != nil {
			return err
		}
		contentType = ct
	}
	cacheControl, err := validateCacheControl(opts.CacheControl)
	if err != nil {
		return err
	}
	if cacheControl == "" && !opts.ReplaceMetadata {
		cacheControl = s.defaultCacheControl
	}
	cleanMeta, err := sanitizeUserMetadata(opts.Metadata)
	if err != nil {
		return err
	}

	src := minio.CopySrcOptions{
		Bucket: srcBucket,
		Object: srcFullKey,
	}
	dst := minio.CopyDestOptions{
		Bucket: s.bucket,
		Object: s.fullKey(dstKey),
	}

	needsReplace := opts.ReplaceMetadata || contentType != "" || cacheControl != "" || len(cleanMeta) > 0
	if needsReplace {
		dst.ReplaceMetadata = true
		dst.CacheControl = cacheControl
		if err := s.populateReplacedCopyDest(ctx, srcBucket, srcFullKey, contentType, cleanMeta, opts.ReplaceMetadata, &dst); err != nil {
			return err
		}
	}

	_, err = s.api.CopyObject(ctx, dst, src)
	return mapS3Error(err)
}

func (s *Store) populateReplacedCopyDest(
	ctx context.Context,
	srcBucket, srcFullKey, contentType string,
	cleanMeta map[string]string,
	replaceAll bool,
	dst *minio.CopyDestOptions,
) error {
	if replaceAll && contentType != "" {
		dst.ContentType = contentType
		if len(cleanMeta) > 0 {
			dst.UserMetadata = cleanMeta
		}
		return nil
	}

	srcInfo, err := s.api.StatObject(ctx, srcBucket, srcFullKey, minio.StatObjectOptions{})
	if err != nil {
		return mapS3Error(err)
	}
	if contentType == "" {
		contentType = srcInfo.ContentType
	}
	if !replaceAll && dst.CacheControl == "" {
		dst.CacheControl = extractCacheControl(srcInfo)
	}
	srcMeta := extractMetadata(srcInfo.UserMetadata)
	finalMeta := make(map[string]string, len(srcMeta)+len(cleanMeta))
	if !replaceAll {
		maps.Copy(finalMeta, srcMeta)
	}
	maps.Copy(finalMeta, cleanMeta)
	dst.ContentType = contentType
	if len(finalMeta) > 0 {
		dst.UserMetadata = finalMeta
	}
	return nil
}
