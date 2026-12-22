// SPDX-License-Identifier: MIT

package s3

import (
	"context"
	"maps"
	"reflect"
	"strings"

	"github.com/abeta-dev/go-app-kit/storage"
	"github.com/minio/minio-go/v7"
)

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
// Cross-store copies always replace metadata so source scope Cache-Control headers never leak
// into the destination store: this Store's WithDefaultCacheControl (or empty when unset) is
// applied while preserving source Content-Type and sanitized user metadata.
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
	return s.copyObject(ctx, other.bucket, srcFullKey, dstKey, CopyOptions{}, true)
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
	return s.copyObject(ctx, s.bucket, s.fullKey(srcKey), dstKey, opts, false)
}

// CopyFrom performs a zero-RAM server-side S3 CopyObject from srcBucket/srcKey into dstKey
// on this Store's bucket (applying this Store's key prefix to dstKey) with optional metadata
// and Cache-Control replacement.
func (s *Store) CopyFrom(ctx context.Context, srcBucket, srcKey, dstKey string, opts CopyOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trimmedSrcBucket, err := validateBucketName(srcBucket)
	if err != nil {
		return err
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
	return s.copyObject(ctx, trimmedSrcBucket, srcKey, dstKey, opts, false)
}

func (s *Store) copyObject(ctx context.Context, srcBucket, srcFullKey, dstKey string, opts CopyOptions, crossStore bool) error {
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

	needsReplace := opts.ReplaceMetadata || crossStore || contentType != "" || cacheControl != "" || len(cleanMeta) > 0
	if needsReplace {
		dst.ReplaceMetadata = true
		dst.CacheControl = cacheControl
		if err := s.populateReplacedCopyDest(ctx, srcBucket, srcFullKey, contentType, cleanMeta, opts.ReplaceMetadata, crossStore, &dst); err != nil {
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
	replaceAll, crossStore bool,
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
		if hasUnsafeHeaderRune(srcInfo.ContentType) {
			return storage.ErrEmptyContentType
		}
		contentType = strings.TrimSpace(srcInfo.ContentType)
	}
	if !replaceAll && !crossStore && dst.CacheControl == "" {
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
