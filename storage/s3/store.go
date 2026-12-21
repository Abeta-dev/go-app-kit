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
	"math"
	"net/http"
	"os"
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
)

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

// Store implements storage.Store and storage.Copier backed by an S3-compatible bucket
// (AWS S3, Cloudflare R2, or MinIO).
type Store struct {
	api            objectAPI
	bucket         string
	keyPrefix      string
	maxObjectBytes int64
	spoolThreshold int64
	partSize       uint64
	now            func() time.Time
	createTemp     func(dir, pattern string) (spoolFile, error)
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
	if raw == "" {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(decoded) != sha256.Size {
		return ""
	}
	return hex.EncodeToString(decoded)
}

func objectInfoToMeta(callerKey string, info minio.ObjectInfo) storage.ObjectMeta {
	return storage.ObjectMeta{
		Key:         callerKey,
		ContentType: info.ContentType,
		SizeBytes:   info.Size,
		SHA256Hex:   parseServerVerifiedSHA256(info),
		CreatedAt:   info.LastModified.UTC(),
		Metadata:    extractMetadata(info.UserMetadata),
	}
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

// Put validates the key, content type, and metadata, enforces maxObjectBytes,
// computes SHA-256 without buffering seekable payloads (and spilling large
// non-seekable streams to an owner-only 0600 temp file), and uploads the object
// to the configured S3 bucket.
func (s *Store) Put(ctx context.Context, in storage.PutInput) (storage.ObjectMeta, error) {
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
		UserMetadata: cleanMeta,
		PartSize:     s.partSize,
	})
	if err != nil {
		return storage.ObjectMeta{}, mapS3Error(err)
	}

	return storage.ObjectMeta{
		Key:         in.Key,
		ContentType: contentType,
		SizeBytes:   prep.size,
		SHA256Hex:   prep.shaHex,
		CreatedAt:   s.now().UTC(),
		Metadata:    cleanMeta,
	}, nil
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

// Delete removes an object from S3. Because S3's DeleteObject API is idempotent and
// succeeds on non-existent keys, Delete performs two round-trips (StatObject followed
// by RemoveObject) so missing objects reliably return storage.ErrObjectNotFound.
func (s *Store) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := storage.ValidateKey(key); err != nil {
		return err
	}

	objectKey := s.fullKey(key)
	if _, err := s.api.StatObject(ctx, s.bucket, objectKey, minio.StatObjectOptions{}); err != nil {
		return mapS3Error(err)
	}
	return mapS3Error(s.api.RemoveObject(ctx, s.bucket, objectKey, minio.RemoveObjectOptions{}))
}

// Copy performs a zero-RAM server-side S3 CopyObject within the configured bucket.
// Existing user metadata (including sha256) is preserved on the destination object.
// Note that S3's single-request CopyObject API is capped at 5 GiB per object.
func (s *Store) Copy(ctx context.Context, srcKey, dstKey string) error {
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

	src := minio.CopySrcOptions{
		Bucket: s.bucket,
		Object: s.fullKey(srcKey),
	}
	dst := minio.CopyDestOptions{
		Bucket: s.bucket,
		Object: s.fullKey(dstKey),
	}
	_, err := s.api.CopyObject(ctx, dst, src)
	return mapS3Error(err)
}
