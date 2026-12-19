package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/abeta-dev/go-app-kit/storage"
	"github.com/minio/minio-go/v7"
)

const (
	defaultMaxObjectBytes int64 = 64 * 1024 * 1024 // 64 MiB
	sha256MetaKey               = "sha256"
)

var (
	// ErrNilClient is returned when NewStore or NewScopedStore receives a nil *minio.Client.
	ErrNilClient = errors.New("storage/s3: minio client must not be nil")
	// ErrEmptyBucket is returned when a bucket name is empty or whitespace.
	ErrEmptyBucket = errors.New("storage/s3: bucket name must not be empty")
	// ErrInvalidEndpoint is returned when ClientConfig.Endpoint is empty or whitespace.
	ErrInvalidEndpoint = errors.New("storage/s3: endpoint must not be empty")
	// ErrEmptyCredentials is returned when static access or secret credentials are missing.
	ErrEmptyCredentials = errors.New("storage/s3: access key and secret key must not be empty")
	// ErrInvalidKeyPrefix is returned when WithKeyPrefix receives an invalid prefix.
	ErrInvalidKeyPrefix = errors.New("storage/s3: invalid key prefix")
	// ErrInvalidContentLength is returned when PresignPutWithLength or PresignPost receives invalid bounds.
	ErrInvalidContentLength = errors.New("storage/s3: invalid content length bounds")
)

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

// WithKeyPrefix namespaces every object stored in the bucket under prefix (e.g., "tenants/acme/").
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

// WithClock configures a deterministic clock source for presigned expiration timestamps.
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
	now            func() time.Time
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
		now:            time.Now,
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

func (s *Store) fullKey(key string) string {
	if s.keyPrefix == "" {
		return key
	}
	return s.keyPrefix + key
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func mapS3Error(err error) error {
	if err == nil {
		return nil
	}
	resp := minio.ToErrorResponse(err)
	if resp.StatusCode == http.StatusNotFound ||
		resp.Code == "NoSuchKey" ||
		resp.Code == "NotFound" ||
		resp.Code == "NoSuchObject" {
		return storage.ErrObjectNotFound
	}
	return err
}

func extractMetadata(raw map[string]string) (userMeta map[string]string, shaHex string) {
	if len(raw) == 0 {
		return nil, ""
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		lk := strings.ToLower(k)
		lk = strings.TrimPrefix(lk, "x-amz-meta-")
		if lk == sha256MetaKey {
			shaHex = strings.ToLower(strings.TrimSpace(v))
			continue
		}
		out[lk] = v
	}
	if len(out) == 0 {
		return nil, shaHex
	}
	return out, shaHex
}

func objectInfoToMeta(callerKey string, info minio.ObjectInfo) storage.ObjectMeta {
	meta, shaHex := extractMetadata(info.UserMetadata)
	return storage.ObjectMeta{
		Key:         callerKey,
		ContentType: info.ContentType,
		SizeBytes:   info.Size,
		SHA256Hex:   shaHex,
		CreatedAt:   info.LastModified.UTC(),
		Metadata:    meta,
	}
}

// Put validates the key and content type, enforces maxObjectBytes, computes SHA-256,
// and uploads the object and metadata to the configured S3 bucket.
func (s *Store) Put(ctx context.Context, in storage.PutInput) (storage.ObjectMeta, error) {
	if err := ctx.Err(); err != nil {
		return storage.ObjectMeta{}, err
	}
	if err := storage.ValidateKey(in.Key); err != nil {
		return storage.ObjectMeta{}, err
	}
	if hasControlChar(in.ContentType) {
		return storage.ObjectMeta{}, storage.ErrEmptyContentType
	}
	contentType := strings.TrimSpace(in.ContentType)
	if contentType == "" {
		return storage.ObjectMeta{}, storage.ErrEmptyContentType
	}

	var data []byte
	if in.Body != nil {
		buf, err := io.ReadAll(io.LimitReader(in.Body, s.maxObjectBytes+1))
		if err != nil {
			return storage.ObjectMeta{}, err
		}
		if int64(len(buf)) > s.maxObjectBytes {
			return storage.ObjectMeta{}, storage.ErrObjectTooLarge
		}
		data = buf
	}

	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])

	userMeta := make(map[string]string, len(in.Metadata)+1)
	maps.Copy(userMeta, in.Metadata)
	userMeta[sha256MetaKey] = shaHex

	objectKey := s.fullKey(in.Key)
	_, err := s.api.PutObject(ctx, s.bucket, objectKey, bytes.NewReader(data), int64(len(data)), minio.PutObjectOptions{
		ContentType:  contentType,
		UserMetadata: userMeta,
	})
	if err != nil {
		return storage.ObjectMeta{}, mapS3Error(err)
	}

	return storage.ObjectMeta{
		Key:         in.Key,
		ContentType: contentType,
		SizeBytes:   int64(len(data)),
		SHA256Hex:   shaHex,
		CreatedAt:   s.now().UTC(),
		Metadata:    maps.Clone(in.Metadata),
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

// Delete removes an object from S3 after verifying it exists so missing keys return storage.ErrObjectNotFound.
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
