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
	"os"
	"reflect"
	"strings"
	"sync"
)

type promoteSpoolFile interface {
	io.ReadWriteSeeker
	io.Closer
	Name() string
}

func defaultCreatePromoteTemp(dir, pattern string) (promoteSpoolFile, error) {
	return os.CreateTemp(dir, pattern)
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
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			name := f.Name()
			_ = f.Close()
			if name != "" {
				_ = os.Remove(name)
			}
		})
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
// client-supplied metadata like S3 x-amz-meta-sha256 can never bypass digest verification, and
// preventing cross-scope Cache-Control leaks by defaulting unset private destinations to
// "private, no-store" and clearing private headers on public promotions); otherwise it streams
// through a bounded in-memory threshold (4 MiB) spilling larger payloads to an owner-only 0600
// temporary file while computing SHA-256 on the fly via io.TeeReader with the same cross-scope
// Cache-Control boundary rules. Once dstKey is durably written, the spool file is released and
// srcKey is deleted.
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
	if srcMeta.SizeBytes > maxBytes {
		_ = rc.Close()
		return ObjectInfo{}, ErrObjectTooLarge
	}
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
		CacheControl: resolvePromoteCacheControl(srcScope, dstScope, dstStore, srcMeta.CacheControl),
		Body:         spooled.reader,
		Metadata:     srcMeta.Metadata,
	})
	spooled.cleanup()
	if err != nil {
		return ObjectInfo{}, err
	}

	if err := srcStore.Delete(ctx, srcKey); err != nil {
		return dstMeta, err
	}
	return dstMeta, nil
}
