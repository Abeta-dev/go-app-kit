package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMemoryStore_Copy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := NewMemoryStore()
	if err != nil {
		t.Fatalf("NewMemoryStore: %v", err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.Copy(canceledCtx, "a/1.txt", "a/2.txt"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if err := store.Copy(ctx, "../bad", "a/2.txt"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for bad srcKey, got %v", err)
	}
	if err := store.Copy(ctx, "a/1.txt", "../bad"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for bad dstKey, got %v", err)
	}
	if err := store.Copy(ctx, "a/1.txt", "a/1.txt"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for identical keys, got %v", err)
	}
	if err := store.Copy(ctx, "a/missing.txt", "a/2.txt"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound, got %v", err)
	}

	_, err = store.Put(ctx, PutInput{
		Key:         "a/src.txt",
		ContentType: "text/plain",
		Body:        strings.NewReader("copy-me"),
		Metadata:    map[string]string{"owner": "team"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := store.Copy(ctx, "a/src.txt", "b/dst.txt"); err != nil {
		t.Fatalf("Copy: %v", err)
	}
	rc, meta, err := store.Get(ctx, "b/dst.txt")
	if err != nil {
		t.Fatalf("Get copied: %v", err)
	}
	data, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(data) != "copy-me" || meta.Key != "b/dst.txt" || meta.Metadata["owner"] != "team" {
		t.Fatalf("unexpected copied object: data=%q meta=%+v", data, meta)
	}
}

func TestLocalStore_Copy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.Copy(canceledCtx, "a/1.txt", "a/2.txt"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if err := store.Copy(ctx, "../bad", "a/2.txt"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for bad srcKey, got %v", err)
	}
	if err := store.Copy(ctx, "a/1.txt", "../bad"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for bad dstKey, got %v", err)
	}
	if err := store.Copy(ctx, "a/1.txt", "a/1.txt"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for identical keys, got %v", err)
	}
	if err := store.Copy(ctx, "a/missing.txt", "a/2.txt"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound, got %v", err)
	}

	_, err = store.Put(ctx, PutInput{
		Key:         "private/src.bin",
		ContentType: "application/octet-stream",
		Body:        bytes.NewReader([]byte("local-stream-copy")),
		Metadata:    map[string]string{"k": "v"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := store.Copy(ctx, "private/src.bin", "public/dst.bin"); err != nil {
		t.Fatalf("LocalStore.Copy: %v", err)
	}
	rc, meta, err := store.Get(ctx, "public/dst.bin")
	if err != nil {
		t.Fatalf("Get copied: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "local-stream-copy" || meta.Key != "public/dst.bin" || meta.Metadata["k"] != "v" {
		t.Fatalf("unexpected local copy: %q %+v", got, meta)
	}

	// Missing payload file with intact metadata -> ErrObjectNotFound
	objPath, _ := store.objectPaths("private/src.bin")
	_ = os.Remove(objPath)
	if err := store.Copy(ctx, "private/src.bin", "public/missing-obj.bin"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound when payload missing, got %v", err)
	}

	// Non-ErrNotExist open error
	simOpenErr := errors.New("permission denied")
	origOpen := store.fs.open
	store.fs.open = func(string, string) (*os.File, error) { return nil, simOpenErr }
	if err := store.Copy(ctx, "public/dst.bin", "public/dst2.bin"); !errors.Is(err, simOpenErr) {
		t.Fatalf("expected simOpenErr, got %v", err)
	}
	store.fs.open = origOpen

	// writeAtomicStream failure on object write and on meta write
	simWriteErr := errors.New("disk full")
	origCreateTemp := store.fs.createTemp
	store.fs.createTemp = func(string, string) (*os.File, error) { return nil, simWriteErr }
	if err := store.Copy(ctx, "public/dst.bin", "public/dst3.bin"); !errors.Is(err, simWriteErr) {
		t.Fatalf("expected simWriteErr on payload write, got %v", err)
	}

	calls := 0
	store.fs.createTemp = func(dir, pattern string) (*os.File, error) {
		calls++
		if calls == 2 {
			return nil, simWriteErr
		}
		return origCreateTemp(dir, pattern)
	}
	if err := store.Copy(ctx, "public/dst.bin", "public/dst4.bin"); !errors.Is(err, simWriteErr) {
		t.Fatalf("expected simWriteErr on meta write, got %v", err)
	}
	store.fs.createTemp = origCreateTemp
}

type nonComparableStore struct {
	tags []string // makes struct non-comparable
	Store
}

type spyCopierStore struct {
	Store
	verifiedSHA256 bool
	copyCalls      int
	getCalls       int
	copyErr        error
	headHook       func(ctx context.Context, key string) (ObjectMeta, error)
	deleteErr      error
	deleteHook     func(ctx context.Context, key string) error
	overrideBytes  int64
}

func (s *spyCopierStore) VerifiedSHA256() bool {
	return s.verifiedSHA256
}

func (s *spyCopierStore) Get(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
	s.getCalls++
	return s.Store.Get(ctx, key)
}

func (s *spyCopierStore) Head(ctx context.Context, key string) (ObjectMeta, error) {
	if s.headHook != nil {
		return s.headHook(ctx, key)
	}
	meta, err := s.Store.Head(ctx, key)
	if err == nil && s.overrideBytes != 0 {
		meta.SizeBytes = s.overrideBytes
	}
	return meta, err
}

func (s *spyCopierStore) Copy(ctx context.Context, srcKey, dstKey string) error {
	s.copyCalls++
	if s.copyErr != nil {
		return s.copyErr
	}
	return s.Store.(Copier).Copy(ctx, srcKey, dstKey)
}

func (s *spyCopierStore) Delete(ctx context.Context, key string) error {
	if s.deleteHook != nil {
		return s.deleteHook(ctx, key)
	}
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.Store.Delete(ctx, key)
}

type unverifiedCopierStore struct {
	*MemoryStore
	copyCalls int
	getCalls  int
	headHook  func(ctx context.Context, key string) (ObjectMeta, error)
}

func (s *unverifiedCopierStore) VerifiedSHA256() bool { return false }

func (s *unverifiedCopierStore) Get(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
	s.getCalls++
	return s.MemoryStore.Get(ctx, key)
}

func (s *unverifiedCopierStore) Head(ctx context.Context, key string) (ObjectMeta, error) {
	if s.headHook != nil {
		return s.headHook(ctx, key)
	}
	return s.MemoryStore.Head(ctx, key)
}

func (s *unverifiedCopierStore) Copy(ctx context.Context, srcKey, dstKey string) error {
	s.copyCalls++
	return s.MemoryStore.Copy(ctx, srcKey, dstKey)
}

func TestScopedStore_Promote_CopierFastPathAndFallbacks(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// Verify sameStore handles nil & non-comparable structs safely without panic
	mem, _ := NewMemoryStore()
	if sameStore(nil, mem) || sameStore(mem, nil) {
		t.Fatalf("sameStore(nil, ...) must be false")
	}
	nc := nonComparableStore{tags: []string{"a"}, Store: mem}
	if sameStore(nc, nc) {
		t.Fatalf("non-comparable Store value must safely return false")
	}

	// 1. Shared store implementing Copier + VerifiedSHA256Store uses zero-RAM Copy (Get is NEVER called!)
	baseMem, _ := NewMemoryStore()
	if !baseMem.VerifiedSHA256() {
		t.Fatalf("MemoryStore must report VerifiedSHA256() == true")
	}
	localCheck, err := NewLocalStore(t.TempDir())
	if err != nil || !localCheck.VerifiedSHA256() {
		t.Fatalf("LocalStore must report VerifiedSHA256() == true, err=%v", err)
	}
	spy := &spyCopierStore{Store: baseMem, verifiedSHA256: true}
	scoped, err := NewScopedStore(spy, spy)
	if err != nil {
		t.Fatalf("NewScopedStore: %v", err)
	}

	payload := []byte("zero-ram-promoted-payload")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	_, err = scoped.Put(ctx, PutInput{
		Key:         "private/staging/file.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	// Wrong checksum fails before Copy or Get
	if _, err := scoped.Promote(ctx, "private/staging/file.pdf", "public/live/file.pdf", strings.Repeat("f", 64)); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
	if spy.copyCalls != 0 || spy.getCalls != 0 {
		t.Fatalf("expected 0 Copy and 0 Get on checksum mismatch, got copy=%d get=%d", spy.copyCalls, spy.getCalls)
	}

	// Oversized object rejected via Head before Copy
	spy.overrideBytes = defaultMaxObjectBytes + 1
	if _, err := scoped.Promote(ctx, "private/staging/file.pdf", "public/live/file.pdf", hexSum); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge, got %v", err)
	}
	spy.overrideBytes = 0

	// Valid promotion uses Copier with 0 Get calls
	info, err := scoped.Promote(ctx, "private/staging/file.pdf", "public/live/file.pdf", hexSum)
	if err != nil {
		t.Fatalf("Promote via Copier failed: %v", err)
	}
	if info.Key != "public/live/file.pdf" || spy.copyCalls != 1 || spy.getCalls != 0 {
		t.Fatalf("expected 1 Copy and 0 Get calls, got copy=%d get=%d info=%+v", spy.copyCalls, spy.getCalls, info)
	}

	// 2. When Head omits SHA256Hex and expectedSHA256 != "", falls back to streaming verification
	_, _ = scoped.Put(ctx, PutInput{
		Key:         "private/staging/nohash.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	})
	spy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		m, err := baseMem.Head(ctx, key)
		m.SHA256Hex = ""
		return m, err
	}
	if _, err := scoped.Promote(ctx, "private/staging/nohash.pdf", "public/live/nohash.pdf", hexSum); err != nil {
		t.Fatalf("Promote fallback failed: %v", err)
	}
	if spy.getCalls != 1 {
		t.Fatalf("expected streaming fallback Get when Head omits SHA256Hex, got getCalls=%d", spy.getCalls)
	}
	spy.headHook = nil

	// 2b. TOCTOU mutation between src Head and Copy: dst Head checksum mismatch deletes dst and returns ErrChecksumMismatch
	_, _ = scoped.Put(ctx, PutInput{
		Key:         "private/staging/toctou.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	})
	spy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		m, err := baseMem.Head(ctx, key)
		if key == "public/live/toctou.pdf" && err == nil {
			m.SHA256Hex = strings.Repeat("a", 64)
		}
		return m, err
	}
	if _, err := scoped.Promote(ctx, "private/staging/toctou.pdf", "public/live/toctou.pdf", hexSum); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch on TOCTOU dst hash mismatch, got %v", err)
	}
	spy.headHook = nil
	if _, err := baseMem.Head(ctx, "public/live/toctou.pdf"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("dstKey must be deleted after post-Copy TOCTOU checksum mismatch, got %v", err)
	}

	// 2c. When dst Head omits SHA256Hex after Copy, clean up dst and fall back to streaming verification
	getCallsBefore := spy.getCalls
	spy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		m, err := baseMem.Head(ctx, key)
		if key == "public/live/toctou-fallback.pdf" && err == nil {
			m.SHA256Hex = ""
		}
		return m, err
	}
	if _, err := scoped.Promote(ctx, "private/staging/toctou.pdf", "public/live/toctou-fallback.pdf", hexSum); err != nil {
		t.Fatalf("Promote fallback on empty dst SHA256Hex failed: %v", err)
	}
	if spy.getCalls != getCallsBefore+1 {
		t.Fatalf("expected streaming fallback Get when dst Head omits SHA256Hex")
	}
	spy.headHook = nil

	// 2d. Regression: pre-existing dstKey must NOT be overwritten or destroyed on checksum mismatch!
	_, _ = scoped.Put(ctx, PutInput{
		Key:         "public/live/existing.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader([]byte("precious-v1-production-object")),
	})
	_, _ = scoped.Put(ctx, PutInput{
		Key:         "private/staging/existing.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader([]byte("mutated-corrupt-staging-bytes")),
	})
	// Simulate stale/spoofed src Head hash matching hexSum while actual staged bytes differ
	spy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		m, err := baseMem.Head(ctx, key)
		if key == "private/staging/existing.pdf" && err == nil {
			m.SHA256Hex = hexSum
		}
		return m, err
	}
	if _, err := scoped.Promote(ctx, "private/staging/existing.pdf", "public/live/existing.pdf", hexSum); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch when staged bytes mismatch expectedSHA256, got %v", err)
	}
	spy.headHook = nil
	rcKeep, _, err := baseMem.Get(ctx, "public/live/existing.pdf")
	if err != nil {
		t.Fatalf("pre-existing dstKey was destroyed after failed Promote: %v", err)
	}
	keptBytes, _ := io.ReadAll(rcKeep)
	_ = rcKeep.Close()
	if string(keptBytes) != "precious-v1-production-object" {
		t.Fatalf("pre-existing dstKey was overwritten on failed Promote: got %q", keptBytes)
	}

	// 2e. Security PoC: Store WITHOUT VerifiedSHA256Store (e.g. S3 mutable x-amz-meta-sha256)
	// cannot bypass expectedSHA256 via spoofed Head().SHA256Hex — must stream-hash and fail closed!
	spy.verifiedSHA256 = false
	_, _ = scoped.Put(ctx, PutInput{
		Key:         "private/staging/spoofed.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader([]byte("tampered-presigned-put-bytes")),
	})
	copyCallsBeforeSpoof := spy.copyCalls
	getCallsBeforeSpoof := spy.getCalls
	spy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		m, err := baseMem.Head(ctx, key)
		if key == "private/staging/spoofed.pdf" && err == nil {
			m.SHA256Hex = hexSum // spoofed user metadata matching expectedSHA256
		}
		return m, err
	}
	if _, err := scoped.Promote(ctx, "private/staging/spoofed.pdf", "public/live/spoofed.pdf", hexSum); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("unverified store with spoofed Head SHA256Hex must fail with ErrChecksumMismatch, got %v", err)
	}
	spy.headHook = nil
	spy.verifiedSHA256 = true
	if spy.copyCalls != copyCallsBeforeSpoof || spy.getCalls != getCallsBeforeSpoof+1 {
		t.Fatalf("unverified store must skip Copy and stream-hash payload: copy=%d->%d get=%d->%d",
			copyCallsBeforeSpoof, spy.copyCalls, getCallsBeforeSpoof, spy.getCalls)
	}
	if _, err := baseMem.Head(ctx, "public/live/spoofed.pdf"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("tampered object must never be written to destination, got %v", err)
	}

	// 2f. Unknown negative srcMeta.SizeBytes falls back to bounded streaming instead of bypassing MaxObjectBytes.
	_, _ = scoped.Put(ctx, PutInput{
		Key:         "private/staging/negsize.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	})
	getCallsBeforeNeg := spy.getCalls
	spy.overrideBytes = -1
	if _, err := scoped.Promote(ctx, "private/staging/negsize.pdf", "public/live/negsize.pdf", ""); err != nil {
		t.Fatalf("Promote with negative Head size must fall back to bounded streaming: %v", err)
	}
	spy.overrideBytes = 0
	if spy.getCalls != getCallsBeforeNeg+1 {
		t.Fatalf("expected streaming fallback when srcMeta.SizeBytes < 0")
	}

	// 2g. Non-ErrObjectNotFound dstStore.Head error propagates immediately without downloading payload.
	_, _ = scoped.Put(ctx, PutInput{
		Key:         "private/staging/dstheaderr.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	})
	simDstHeadErr := errors.New("access denied")
	getCallsBeforeDstErr := spy.getCalls
	copyCallsBeforeDstErr := spy.copyCalls
	spy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		if key == "public/live/dstheaderr.pdf" {
			return ObjectMeta{}, simDstHeadErr
		}
		return baseMem.Head(ctx, key)
	}
	if _, err := scoped.Promote(ctx, "private/staging/dstheaderr.pdf", "public/live/dstheaderr.pdf", hexSum); !errors.Is(err, simDstHeadErr) {
		t.Fatalf("expected simDstHeadErr immediately, got %v", err)
	}
	spy.headHook = nil
	if spy.getCalls != getCallsBeforeDstErr || spy.copyCalls != copyCallsBeforeDstErr {
		t.Fatalf("non-NotFound dst Head error must not download or copy: get=%d->%d copy=%d->%d",
			getCallsBeforeDstErr, spy.getCalls, copyCallsBeforeDstErr, spy.copyCalls)
	}

	// 2h. Cleanup Delete failures in verifyCopiedDestination propagate instead of being swallowed.
	simCleanupErr := errors.New("cleanup delete failed")
	spy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		m, err := baseMem.Head(ctx, key)
		if key == "public/live/cleanup-empty.pdf" && err == nil {
			m.SHA256Hex = ""
		}
		return m, err
	}
	spy.deleteHook = func(ctx context.Context, key string) error {
		if key == "public/live/cleanup-empty.pdf" {
			return simCleanupErr
		}
		return baseMem.Delete(ctx, key)
	}
	if _, err := scoped.Promote(ctx, "private/staging/dstheaderr.pdf", "public/live/cleanup-empty.pdf", hexSum); !errors.Is(err, simCleanupErr) {
		t.Fatalf("expected cleanup Delete error on empty dst SHA256Hex, got %v", err)
	}
	spy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		m, err := baseMem.Head(ctx, key)
		if key == "public/live/cleanup-mismatch.pdf" && err == nil {
			m.SHA256Hex = strings.Repeat("b", 64)
		}
		return m, err
	}
	spy.deleteHook = func(ctx context.Context, key string) error {
		if key == "public/live/cleanup-mismatch.pdf" {
			return simCleanupErr
		}
		return baseMem.Delete(ctx, key)
	}
	if _, err := scoped.Promote(ctx, "private/staging/dstheaderr.pdf", "public/live/cleanup-mismatch.pdf", hexSum); !errors.Is(err, ErrChecksumMismatch) || !errors.Is(err, simCleanupErr) {
		t.Fatalf("expected joined ErrChecksumMismatch and cleanup error, got %v", err)
	}
	spy.headHook = nil
	spy.deleteHook = nil

	// 3. Copy error, dst Head error, and src Delete error on Copier path
	_, _ = scoped.Put(ctx, PutInput{
		Key:         "private/staging/errs.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	})
	simCopyErr := errors.New("copy failed")
	spy.copyErr = simCopyErr
	if _, err := scoped.Promote(ctx, "private/staging/errs.pdf", "public/live/errs.pdf", ""); !errors.Is(err, simCopyErr) {
		t.Fatalf("expected simCopyErr, got %v", err)
	}
	spy.copyErr = nil

	simHeadErr := errors.New("dst head failed")
	spy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		if key == "public/live/errs2.pdf" {
			return ObjectMeta{}, simHeadErr
		}
		return baseMem.Head(ctx, key)
	}
	if _, err := scoped.Promote(ctx, "private/staging/errs.pdf", "public/live/errs2.pdf", ""); !errors.Is(err, simHeadErr) {
		t.Fatalf("expected simHeadErr, got %v", err)
	}
	spy.headHook = nil

	simDelErr := errors.New("delete failed")
	spy.deleteErr = simDelErr
	gotInfo, err := scoped.Promote(ctx, "private/staging/errs.pdf", "public/live/errs3.pdf", "")
	if !errors.Is(err, simDelErr) || gotInfo.Key != "public/live/errs3.pdf" {
		t.Fatalf("expected simDelErr with dstMeta, got info=%+v err=%v", gotInfo, err)
	}

	// Cross-store fallback when source key is missing covers srcStore.Get error path
	otherPub, _ := NewMemoryStore()
	otherPriv, _ := NewMemoryStore()
	crossScoped, _ := NewScopedStore(otherPub, otherPriv)
	if _, err := crossScoped.Promote(ctx, "private/missing.pdf", "public/dst.pdf", ""); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound on cross-store missing src, got %v", err)
	}

	// 4. Regression: untrusted Copier store (VerifiedSHA256() == false) with forged Head SHA256Hex
	// MUST NOT use Copier fast path; it must fall back to streaming Get -> SHA-256 and reject malicious bytes!
	unverifiedMem, _ := NewMemoryStore()
	unverified := &unverifiedCopierStore{MemoryStore: unverifiedMem}
	unverifiedScoped, err := NewScopedStore(unverified, unverified)
	if err != nil {
		t.Fatalf("NewScopedStore unverified: %v", err)
	}
	if _, err := unverifiedScoped.Put(ctx, PutInput{
		Key:         "private/staging/evil.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader([]byte("malicious-bytes-not-matching-expected")),
	}); err != nil {
		t.Fatalf("Put evil.pdf: %v", err)
	}
	// Simulate client-forged Head SHA256Hex matching benign hexSum
	unverified.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		m, err := unverifiedMem.Head(ctx, key)
		if err == nil {
			m.SHA256Hex = hexSum
		}
		return m, err
	}
	if _, err := unverifiedScoped.Promote(ctx, "private/staging/evil.pdf", "public/live/evil.pdf", hexSum); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch for forged Head digest on unverified Copier, got %v", err)
	}
	if unverified.copyCalls != 0 || unverified.getCalls != 1 {
		t.Fatalf("expected 0 Copy and 1 streaming Get on unverified Copier, got copy=%d get=%d", unverified.copyCalls, unverified.getCalls)
	}
	if _, err := unverifiedMem.Head(ctx, "public/live/evil.pdf"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("unverified malicious object must never be promoted to public/, head err=%v", err)
	}

	// 5. Cleanup Delete error propagation on post-Copy verification failure (both empty dst hash and mismatched dst hash)
	cleanupBase, _ := NewMemoryStore()
	cleanupSpy := &spyCopierStore{Store: cleanupBase, verifiedSHA256: true}
	cleanupScoped, _ := NewScopedStore(cleanupSpy, cleanupSpy)
	_, _ = cleanupScoped.Put(ctx, PutInput{
		Key:         "private/staging/cleanup.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	})
	cleanupErr := errors.New("cleanup delete failed")
	cleanupSpy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		m, err := cleanupBase.Head(ctx, key)
		if key == "public/live/cleanup-empty.pdf" && err == nil {
			m.SHA256Hex = ""
		}
		return m, err
	}
	cleanupSpy.deleteHook = func(ctx context.Context, key string) error {
		return cleanupErr
	}
	if _, err := cleanupScoped.Promote(ctx, "private/staging/cleanup.pdf", "public/live/cleanup-empty.pdf", hexSum); !errors.Is(err, cleanupErr) {
		t.Fatalf("expected cleanupErr when Delete fails after empty dst SHA256Hex, got %v", err)
	}

	cleanupSpy.headHook = func(ctx context.Context, key string) (ObjectMeta, error) {
		m, err := cleanupBase.Head(ctx, key)
		if key == "public/live/cleanup-mismatch.pdf" && err == nil {
			m.SHA256Hex = strings.Repeat("b", 64)
		}
		return m, err
	}
	_, mismatchCleanupErr := cleanupScoped.Promote(ctx, "private/staging/cleanup.pdf", "public/live/cleanup-mismatch.pdf", hexSum)
	if !errors.Is(mismatchCleanupErr, ErrChecksumMismatch) || !errors.Is(mismatchCleanupErr, cleanupErr) {
		t.Fatalf("expected joined ErrChecksumMismatch + cleanupErr, got %v", mismatchCleanupErr)
	}

	// 6. Post-Copy Head failure when expectedSHA256 != "" MUST clean up the unverified destination (even under canceled ctx!)
	headFailBase, _ := NewMemoryStore()
	headFailSpy := &spyCopierStore{Store: headFailBase, verifiedSHA256: true}
	headFailScoped, _ := NewScopedStore(headFailSpy, headFailSpy)
	_, _ = headFailScoped.Put(ctx, PutInput{
		Key:         "private/staging/headfail.pdf",
		ContentType: "application/pdf",
		Body:        bytes.NewReader(payload),
	})
	cancelCtx, cancelHead := context.WithCancel(ctx)
	dstHeadCalls := 0
	headBoom := errors.New("head failed after copy")
	headFailSpy.headHook = func(hCtx context.Context, key string) (ObjectMeta, error) {
		if key == "public/live/headfail.pdf" {
			dstHeadCalls++
			if dstHeadCalls == 1 {
				return ObjectMeta{}, ErrObjectNotFound
			}
			cancelHead()
			return ObjectMeta{}, headBoom
		}
		return headFailBase.Head(hCtx, key)
	}
	if _, err := headFailScoped.Promote(cancelCtx, "private/staging/headfail.pdf", "public/live/headfail.pdf", hexSum); !errors.Is(err, headBoom) {
		t.Fatalf("expected headBoom after post-copy Head error, got %v", err)
	}
	if _, err := headFailBase.Head(ctx, "public/live/headfail.pdf"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("unverified destination must be deleted even after caller ctx canceled, head err=%v", err)
	}

	// Post-Copy Head failure + cleanup Delete error must join both errors cleanly.
	dstHeadCalls = 0
	headFailSpy.deleteHook = func(_ context.Context, _ string) error {
		return cleanupErr
	}
	_, joinedHeadErr := headFailScoped.Promote(ctx, "private/staging/headfail.pdf", "public/live/headfail.pdf", hexSum)
	if !errors.Is(joinedHeadErr, headBoom) || !errors.Is(joinedHeadErr, cleanupErr) {
		t.Fatalf("expected joined headBoom + cleanupErr, got %v", joinedHeadErr)
	}
	_ = time.Second
}

type spyCrossBucketStore struct {
	*MemoryStore
	canCopy    bool
	defaultCC  string
	copyCalls  int
	getCalls   int
	copyErr    error
	lastSrcKey string
	lastDstKey string
}

func (s *spyCrossBucketStore) DefaultCacheControl() string {
	return s.defaultCC
}

func (s *spyCrossBucketStore) Put(ctx context.Context, in PutInput) (ObjectMeta, error) {
	if strings.TrimSpace(in.CacheControl) == "" && s.defaultCC != "" {
		in.CacheControl = s.defaultCC
	}
	return s.MemoryStore.Put(ctx, in)
}

func (s *spyCrossBucketStore) Get(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
	s.getCalls++
	return s.MemoryStore.Get(ctx, key)
}

func (s *spyCrossBucketStore) CanCopyFrom(src Store) bool {
	if !s.canCopy {
		return false
	}
	_, ok := src.(*spyCrossBucketStore)
	return ok
}

func (s *spyCrossBucketStore) CopyFromStore(ctx context.Context, src Store, srcKey, dstKey string) error {
	s.copyCalls++
	s.lastSrcKey = srcKey
	s.lastDstKey = dstKey
	if s.copyErr != nil {
		return s.copyErr
	}
	srcSpy := src.(*spyCrossBucketStore)
	srcSpy.mu.RLock()
	obj, ok := srcSpy.objects[srcKey]
	srcSpy.mu.RUnlock()
	if !ok {
		return ErrObjectNotFound
	}
	dstMeta := cloneObjectMeta(obj.meta)
	dstMeta.Key = dstKey
	dstMeta.CacheControl = s.defaultCC
	s.mu.Lock()
	s.objects[dstKey] = storedObject{
		meta: dstMeta,
		data: append([]byte(nil), obj.data...),
	}
	s.mu.Unlock()
	return nil
}

func TestCacheControl_Put_CopyWithOptions_And_CrossBucketPromote(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("StructuralAccessors", func(t *testing.T) {
		in := PutInput{CacheControl: "public, max-age=3600"}
		if got := in.CacheControlValue(); got != "public, max-age=3600" {
			t.Fatalf("CacheControlValue: got %q", got)
		}
		var metaProbe ObjectMeta
		metaProbe.SetCacheControl("private, no-store")
		if metaProbe.CacheControl != "private, no-store" {
			t.Fatalf("SetCacheControl: got %q", metaProbe.CacheControl)
		}
	})

	t.Run("HeaderValidationBoundsAndWhitespace", func(t *testing.T) {
		mem, err := NewMemoryStore(WithSigningSecret([]byte("secret-key")))
		if err != nil {
			t.Fatalf("NewMemoryStore: %v", err)
		}
		badCCs := []string{
			"public\r\nX-Injected: 1",
			"public\u202e",
			"public\u200e",
			"public\u200f",
			"public\u061c",
			"\ufeffpublic",
			"public\u200b",
			"public, café",
			strings.Repeat("a", maxCacheControlBytes+1),
		}
		for _, badCC := range badCCs {
			if _, err := mem.Put(ctx, PutInput{
				Key:          "cc/bad.txt",
				ContentType:  "text/plain",
				CacheControl: badCC,
				Body:         strings.NewReader("x"),
			}); !errors.Is(err, ErrInvalidCacheControl) {
				t.Fatalf("expected ErrInvalidCacheControl for %q (len=%d), got %v", badCC, len(badCC), err)
			}
		}
		for _, badCT := range []string{"text/plain\u0085", "text/plain\u202e", "text/plain\u200b", "   "} {
			if _, err := mem.Put(ctx, PutInput{
				Key:         "cc/bad-ct.txt",
				ContentType: badCT,
				Body:        strings.NewReader("x"),
			}); !errors.Is(err, ErrEmptyContentType) {
				t.Fatalf("Put bad ContentType %q: expected ErrEmptyContentType, got %v", badCT, err)
			}
			if _, err := mem.PresignPut(ctx, "cc/bad-ct.txt", badCT, time.Minute); !errors.Is(err, ErrEmptyContentType) {
				t.Fatalf("PresignPut bad ContentType %q: expected ErrEmptyContentType, got %v", badCT, err)
			}
		}

		// Whitespace-only CacheControl on CopyWithOptions (ReplaceMetadata: false) preserves source CacheControl.
		_, err = mem.Put(ctx, PutInput{
			Key:          "cc/ws-src.txt",
			ContentType:  "text/plain",
			CacheControl: "public, max-age=600",
			Body:         strings.NewReader("ws"),
		})
		if err != nil {
			t.Fatalf("Put: %v", err)
		}
		if err := mem.CopyWithOptions(ctx, "cc/ws-src.txt", "cc/ws-dst.txt", CopyOptions{
			CacheControl: "   ",
		}); err != nil {
			t.Fatalf("CopyWithOptions whitespace CC: %v", err)
		}
		gotMeta, err := mem.Head(ctx, "cc/ws-dst.txt")
		if err != nil || gotMeta.CacheControl != "public, max-age=600" {
			t.Fatalf("whitespace-only CacheControl must preserve source header: meta=%+v err=%v", gotMeta, err)
		}
	})

	t.Run("MemoryAndLocalPutAndCopyWithOptions", func(t *testing.T) {
		mem, err := NewMemoryStore()
		if err != nil {
			t.Fatalf("NewMemoryStore: %v", err)
		}
		loc, err := NewLocalStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewLocalStore: %v", err)
		}

		for name, st := range map[string]struct {
			store  Store
			copier OptionCopier
		}{
			"memory": {store: mem, copier: mem},
			"local":  {store: loc, copier: loc},
		} {
			putMeta, err := st.store.Put(ctx, PutInput{
				Key:          "cc/src.txt",
				ContentType:  "text/plain",
				CacheControl: "  private, no-store  ",
				Body:         strings.NewReader("payload-cc"),
				Metadata:     map[string]string{"a": "1"},
			})
			if err != nil || putMeta.CacheControl != "private, no-store" {
				t.Fatalf("%s: Put CacheControl: meta=%+v err=%v", name, putMeta, err)
			}
			headMeta, err := st.store.Head(ctx, "cc/src.txt")
			if err != nil || headMeta.CacheControl != "private, no-store" {
				t.Fatalf("%s: Head CacheControl: meta=%+v err=%v", name, headMeta, err)
			}

			if err := st.copier.CopyWithOptions(ctx, "cc/src.txt", "cc/merged.txt", CopyOptions{
				ContentType:  "text/markdown",
				CacheControl: "public, max-age=31536000, immutable",
				Metadata:     map[string]string{"b": "2"},
			}); err != nil {
				t.Fatalf("%s: CopyWithOptions merge: %v", name, err)
			}
			m1, err := st.store.Head(ctx, "cc/merged.txt")
			if err != nil || m1.ContentType != "text/markdown" || m1.CacheControl != "public, max-age=31536000, immutable" ||
				m1.Metadata["a"] != "1" || m1.Metadata["b"] != "2" {
				t.Fatalf("%s: merged meta mismatch: %+v err=%v", name, m1, err)
			}

			_, _ = st.store.Put(ctx, PutInput{Key: "cc/nometa.txt", ContentType: "text/plain", Body: strings.NewReader("z")})
			if err := st.copier.CopyWithOptions(ctx, "cc/nometa.txt", "cc/nometa-dst.txt", CopyOptions{
				Metadata: map[string]string{"k": "v"},
			}); err != nil {
				t.Fatalf("%s: CopyWithOptions nil src meta merge: %v", name, err)
			}
			mNil, err := st.store.Head(ctx, "cc/nometa-dst.txt")
			if err != nil || mNil.Metadata["k"] != "v" {
				t.Fatalf("%s: expected merged metadata on nil src meta: %+v err=%v", name, mNil, err)
			}

			if err := st.copier.CopyWithOptions(ctx, "cc/src.txt", "cc/replaced.txt", CopyOptions{
				ReplaceMetadata: true,
				Metadata:        map[string]string{"fresh": "yes"},
			}); err != nil {
				t.Fatalf("%s: CopyWithOptions replace: %v", name, err)
			}
			m2, err := st.store.Head(ctx, "cc/replaced.txt")
			if err != nil || m2.CacheControl != "" || m2.Metadata["a"] != "" || m2.Metadata["fresh"] != "yes" {
				t.Fatalf("%s: replaced meta mismatch: %+v err=%v", name, m2, err)
			}

			if err := st.copier.CopyWithOptions(ctx, "cc/src.txt", "cc/bad-ct.txt", CopyOptions{
				ContentType: "   ",
			}); !errors.Is(err, ErrEmptyContentType) {
				t.Fatalf("%s: expected ErrEmptyContentType, got %v", name, err)
			}
			if err := st.copier.CopyWithOptions(ctx, "cc/src.txt", "cc/bad-cc.txt", CopyOptions{
				CacheControl: "public\u202e",
			}); !errors.Is(err, ErrInvalidCacheControl) {
				t.Fatalf("%s: expected ErrInvalidCacheControl, got %v", name, err)
			}
		}
	})

	t.Run("CrossBucketCopierPromoteAndFallbackCacheControlParity", func(t *testing.T) {
		const pubDefaultCC = "public, max-age=31536000, immutable"
		const privDefaultCC = "private, no-store"

		pubBase, _ := NewMemoryStore(WithMaxObjectBytes(16))
		privBase, _ := NewMemoryStore(WithMaxObjectBytes(64))
		pubSpy := &spyCrossBucketStore{MemoryStore: pubBase, canCopy: true, defaultCC: pubDefaultCC}
		privSpy := &spyCrossBucketStore{MemoryStore: privBase, canCopy: true, defaultCC: privDefaultCC}

		scoped, err := NewScopedStore(pubSpy, privSpy)
		if err != nil {
			t.Fatalf("NewScopedStore: %v", err)
		}

		payload := []byte("cross-bucket")
		sum := sha256.Sum256(payload)
		hexSum := hex.EncodeToString(sum[:])

		_, err = scoped.Put(ctx, PutInput{
			Key:         "private/stage/img.png",
			ContentType: "image/png",
			Body:        bytes.NewReader(payload),
		})
		if err != nil {
			t.Fatalf("Put staged: %v", err)
		}

		// Oversized source rejected via Head against dstStore.MaxObjectBytes() with 0 Get and 0 Copy calls.
		_, _ = scoped.Put(ctx, PutInput{
			Key:         "private/stage/too-big.bin",
			ContentType: "application/octet-stream",
			Body:        bytes.NewReader(make([]byte, 32)),
		})
		if _, err := scoped.Promote(ctx, "private/stage/too-big.bin", "public/live/too-big.bin", ""); !errors.Is(err, ErrObjectTooLarge) {
			t.Fatalf("expected ErrObjectTooLarge via Head check, got %v", err)
		}
		if privSpy.getCalls != 0 || pubSpy.copyCalls != 0 {
			t.Fatalf("oversized cross-bucket promote must not call Get or CopyFromStore: get=%d copy=%d", privSpy.getCalls, pubSpy.copyCalls)
		}

		// Fast path executes server-side CopyFromStore with 0 Get calls and applies pubDefaultCC.
		info, err := scoped.Promote(ctx, "private/stage/img.png", "public/live/img.png", hexSum)
		if err != nil {
			t.Fatalf("cross-bucket Promote failed: %v", err)
		}
		if info.Key != "public/live/img.png" || info.CacheControl != pubDefaultCC ||
			privSpy.getCalls != 0 || pubSpy.copyCalls != 1 || pubSpy.lastSrcKey != "private/stage/img.png" || pubSpy.lastDstKey != "public/live/img.png" {
			t.Fatalf("unexpected cross-bucket promote result: info=%+v get=%d copy=%d", info, privSpy.getCalls, pubSpy.copyCalls)
		}
		if _, err := privSpy.Head(ctx, "private/stage/img.png"); !errors.Is(err, ErrObjectNotFound) {
			t.Fatalf("source must be deleted after cross-bucket Promote, got %v", err)
		}

		// Streaming fallback (CanCopyFrom=false) with configured dst DefaultCacheControl() MUST apply
		// pubDefaultCC instead of leaking privDefaultCC ("private, no-store") onto public objects!
		pubSpy.canCopy = false
		_, _ = scoped.Put(ctx, PutInput{
			Key:         "private/stage/fallback-scoped.txt",
			ContentType: "text/plain",
			Body:        strings.NewReader("small"),
		})
		fbScopedInfo, err := scoped.Promote(ctx, "private/stage/fallback-scoped.txt", "public/live/fallback-scoped.txt", "")
		if err != nil || fbScopedInfo.CacheControl != pubDefaultCC || privSpy.getCalls != 1 {
			t.Fatalf("streaming fallback must match fast-path PublicCacheControl (not leak private CC): info=%+v get=%d err=%v",
				fbScopedInfo, privSpy.getCalls, err)
		}

		// Streaming fallback when dstStore (ScopePublic) has NO default CacheControl MUST NOT leak
		// private-scope CacheControl onto public objects (resets to "").
		pubSpy.defaultCC = ""
		_, _ = scoped.Put(ctx, PutInput{
			Key:          "private/stage/fallback.txt",
			ContentType:  "text/plain",
			CacheControl: "private, no-store",
			Body:         strings.NewReader("small"),
		})
		fbInfo, err := scoped.Promote(ctx, "private/stage/fallback.txt", "public/live/fallback.txt", "")
		if err != nil || fbInfo.CacheControl != "" || privSpy.getCalls != 2 {
			t.Fatalf("expected private->public with unset default to clear CacheControl: info=%+v get=%d err=%v", fbInfo, privSpy.getCalls, err)
		}

		// Zero-RAM CrossBucketCopier fast path for private -> public with unset destination default
		// MUST clear source private Cache-Control without streaming payload bytes.
		pubSpy.canCopy = true
		pubCopyCallsBefore := pubSpy.copyCalls
		privGetCallsBefore := privSpy.getCalls
		_, _ = scoped.Put(ctx, PutInput{
			Key:          "private/stage/fast-unset.txt",
			ContentType:  "text/plain",
			CacheControl: "private, no-store",
			Body:         strings.NewReader("fast-unset"),
		})
		fastUnsetInfo, err := scoped.Promote(ctx, "private/stage/fast-unset.txt", "public/live/fast-unset.txt", "")
		if err != nil || fastUnsetInfo.CacheControl != "" || pubSpy.copyCalls != pubCopyCallsBefore+1 || privSpy.getCalls != privGetCallsBefore {
			t.Fatalf("private->public zero-RAM fast path with unset default must clear CacheControl without streaming: info=%+v copy=%d->%d get=%d->%d err=%v",
				fastUnsetInfo, pubCopyCallsBefore, pubSpy.copyCalls, privGetCallsBefore, privSpy.getCalls, err)
		}

		// Cross-scope public -> private when dstStore has NO default CacheControl MUST NOT inherit
		// "public, ..." onto a private object (defaults private destination to "private, no-store",
		// even when dstStore is a CrossBucketCopier!).
		privSpy.defaultCC = ""
		pubSpy.canCopy = true
		privSpy.canCopy = true
		_, _ = scoped.Put(ctx, PutInput{
			Key:          "public/live/asset.txt",
			ContentType:  "text/plain",
			CacheControl: "public, max-age=31536000, immutable",
			Body:         strings.NewReader("secret"),
		})
		privCopyCallsBefore := privSpy.copyCalls
		demoted, err := scoped.Promote(ctx, "public/live/asset.txt", "private/archive/asset.txt", "")
		if err != nil || demoted.CacheControl != defaultPrivateCacheControl || privSpy.copyCalls != privCopyCallsBefore {
			t.Fatalf("public->private with unset default must enforce private, no-store without leaking public CC: info=%+v copyCalls=%d->%d err=%v",
				demoted, privCopyCallsBefore, privSpy.copyCalls, err)
		}

		// Shared store implementing OptionCopier (MemoryStore) enforces cross-scope Cache-Control
		// boundaries in both directions without leaking headers across scopes.
		sharedMem, _ := NewMemoryStore()
		sharedScoped, err := NewScopedStore(sharedMem, sharedMem)
		if err != nil {
			t.Fatalf("NewScopedStore(sharedMem): %v", err)
		}
		_, _ = sharedScoped.Put(ctx, PutInput{
			Key:          "public/shared/pub.txt",
			ContentType:  "text/plain",
			CacheControl: "public, max-age=31536000, immutable",
			Body:         strings.NewReader("body"),
			Metadata:     map[string]string{"owner": "team"},
		})
		sharedPriv, err := sharedScoped.Promote(ctx, "public/shared/pub.txt", "private/shared/pub.txt", "")
		if err != nil || sharedPriv.CacheControl != defaultPrivateCacheControl || sharedPriv.Metadata["owner"] != "team" {
			t.Fatalf("shared OptionCopier public->private must set private, no-store: info=%+v err=%v", sharedPriv, err)
		}
		sharedPub, err := sharedScoped.Promote(ctx, "private/shared/pub.txt", "public/shared/repub.txt", "")
		if err != nil || sharedPub.CacheControl != "" || sharedPub.ContentType != "text/plain" || sharedPub.Metadata["owner"] != "team" {
			t.Fatalf("shared OptionCopier private->public with unset default must clear CacheControl while preserving metadata: info=%+v err=%v", sharedPub, err)
		}

		// Shared store implementing OptionCopier + DefaultCacheControlProvider applies its default on cross-scope copy.
		defaultSharedMem, _ := NewMemoryStore()
		defaultShared := &spyCrossBucketStore{MemoryStore: defaultSharedMem, defaultCC: "private, max-age=60"}
		defaultSharedScoped, _ := NewScopedStore(defaultShared, defaultShared)
		_, _ = defaultSharedScoped.Put(ctx, PutInput{
			Key:          "public/d/a.txt",
			ContentType:  "text/plain",
			CacheControl: "public, max-age=3600",
			Body:         strings.NewReader("x"),
		})
		gotDefShared, err := defaultSharedScoped.Promote(ctx, "public/d/a.txt", "private/d/a.txt", "")
		if err != nil || gotDefShared.CacheControl != "private, max-age=60" {
			t.Fatalf("shared store with DefaultCacheControl must apply default on cross-scope copy: info=%+v err=%v", gotDefShared, err)
		}

		// Shared store implementing ONLY Copier (not OptionCopier) falls back to streaming when
		// cross-scope Promote must rewrite Cache-Control (never leaking public CC into private!).
		copierOnlyBase, _ := NewMemoryStore()
		copierOnly := &spyCopierStore{Store: copierOnlyBase, verifiedSHA256: true}
		copierOnlyScoped, _ := NewScopedStore(copierOnly, copierOnly)
		_, _ = copierOnlyScoped.Put(ctx, PutInput{
			Key:          "public/only/a.txt",
			ContentType:  "text/plain",
			CacheControl: "public, max-age=86400",
			Body:         strings.NewReader("x"),
		})
		coInfo, err := copierOnlyScoped.Promote(ctx, "public/only/a.txt", "private/only/a.txt", "")
		if err != nil || coInfo.CacheControl != defaultPrivateCacheControl || copierOnly.copyCalls != 0 || copierOnly.getCalls != 1 {
			t.Fatalf("Copier-only store must fall back to streaming on cross-scope CC rewrite: info=%+v copy=%d get=%d err=%v",
				coInfo, copierOnly.copyCalls, copierOnly.getCalls, err)
		}

		// Shared backing store NOT implementing Copier falls back cleanly to streaming Promote,
		// preserving Cache-Control on intra-scope moves while enforcing boundary rules cross-scope.
		type plainStore struct{ Store }
		plainBase, _ := NewMemoryStore()
		plain := &plainStore{Store: plainBase}
		plainScoped, err := NewScopedStore(plain, plain)
		if err != nil {
			t.Fatalf("NewScopedStore(plain): %v", err)
		}
		_, _ = plainScoped.Put(ctx, PutInput{
			Key:          "private/stage/intra.txt",
			ContentType:  "text/plain",
			CacheControl: "private, max-age=120",
			Body:         strings.NewReader("ok"),
		})
		intraInfo, err := plainScoped.Promote(ctx, "private/stage/intra.txt", "private/live/intra.txt", "")
		if err != nil || intraInfo.CacheControl != "private, max-age=120" {
			t.Fatalf("intra-scope streaming fallback must preserve CacheControl: info=%+v err=%v", intraInfo, err)
		}
		_, _ = plainScoped.Put(ctx, PutInput{Key: "private/stage/p.txt", ContentType: "text/plain", Body: strings.NewReader("ok")})
		if _, err := plainScoped.Promote(ctx, "private/stage/p.txt", "public/live/p.txt", ""); err != nil {
			t.Fatalf("shared non-Copier fallback failed: %v", err)
		}
	})
}

type fakeSpoolFile struct {
	name     string
	writeErr error
	seekErr  error
	buf      bytes.Buffer
	closed   bool
}

func (f *fakeSpoolFile) Read(p []byte) (int, error) { return f.buf.Read(p) }
func (f *fakeSpoolFile) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.buf.Write(p)
}
func (f *fakeSpoolFile) Seek(_ int64, _ int) (int64, error) {
	if f.seekErr != nil {
		return 0, f.seekErr
	}
	return 0, nil
}
func (f *fakeSpoolFile) Close() error {
	f.closed = true
	return nil
}
func (f *fakeSpoolFile) Name() string { return f.name }

type chunkErrReader struct {
	chunks [][]byte
	idx    int
	err    error
}

func (c *chunkErrReader) Read(p []byte) (int, error) {
	if c.idx < len(c.chunks) {
		n := copy(p, c.chunks[c.idx])
		c.idx++
		return n, nil
	}
	return 0, c.err
}

func (c *chunkErrReader) Close() error { return nil }

type customGetReaderStore struct {
	Store
	getFn func(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error)
}

func (c *customGetReaderStore) Get(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
	return c.getFn(ctx, key)
}

func TestScopedStore_Promote_TempFileSpooler(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Real temp-file spill on Promote exceeding spoolThreshold: verifies SHA-256 on the fly,
	// seeks back to 0 for destination Put, and removes temp file on both success and mismatch.
	pub, err := NewMemoryStore(WithMaxObjectBytes(128))
	if err != nil {
		t.Fatalf("NewMemoryStore(pub): %v", err)
	}
	priv, err := NewMemoryStore(WithMaxObjectBytes(256))
	if err != nil {
		t.Fatalf("NewMemoryStore(priv): %v", err)
	}
	scoped, err := NewScopedStore(pub, priv)
	if err != nil {
		t.Fatalf("NewScopedStore: %v", err)
	}
	scoped.spoolThreshold = 16

	var mu sync.Mutex
	var createdTempPaths []string
	scoped.createTemp = func(dir, pattern string) (promoteSpoolFile, error) {
		f, err := defaultCreatePromoteTemp(dir, pattern)
		if err == nil {
			mu.Lock()
			createdTempPaths = append(createdTempPaths, f.Name())
			mu.Unlock()
		}
		return f, err
	}

	payload := bytes.Repeat([]byte("abeta-stream-spool-"), 4) // 76 bytes (> 16 threshold, <= 128 max)
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	if _, err := priv.Put(ctx, PutInput{
		Key:         "private/stage/large.bin",
		ContentType: "application/octet-stream",
		Body:        bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("priv.Put: %v", err)
	}

	// Mismatch fails closed BEFORE destination Put and cleans up temp file.
	if _, err := scoped.Promote(ctx, "private/stage/large.bin", "public/live/large.bin", strings.Repeat("f", 64)); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch on spooled Promote, got %v", err)
	}
	if _, err := pub.Head(ctx, "public/live/large.bin"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("destination must not exist after spooled checksum mismatch, got %v", err)
	}

	// Matching expectedSHA256 promotes cleanly from spooled temp file and deletes source.
	info, err := scoped.Promote(ctx, "private/stage/large.bin", "public/live/large.bin", wantHex)
	if err != nil {
		t.Fatalf("spooled Promote failed: %v", err)
	}
	if info.SHA256Hex != wantHex || info.SizeBytes != int64(len(payload)) {
		t.Fatalf("unexpected spooled Promote meta: %+v", info)
	}
	rc, _, err := pub.Get(ctx, "public/live/large.bin")
	if err != nil {
		t.Fatalf("pub.Get: %v", err)
	}
	gotBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("spooled payload mismatch: len=%d want=%d", len(gotBytes), len(payload))
	}

	// 1a. Honest oversized SrcMeta.SizeBytes > maxBytes fails fast BEFORE creating a temp file.
	oversized := bytes.Repeat([]byte("Z"), 200) // > 128 max
	if _, err := priv.Put(ctx, PutInput{
		Key:         "private/stage/oversized.bin",
		ContentType: "application/octet-stream",
		Body:        bytes.NewReader(oversized),
	}); err != nil {
		t.Fatalf("priv.Put(oversized): %v", err)
	}
	mu.Lock()
	spillsBeforeFastFail := len(createdTempPaths)
	mu.Unlock()
	if _, err := scoped.Promote(ctx, "private/stage/oversized.bin", "public/live/oversized.bin", ""); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge on fast-fail oversized source, got %v", err)
	}
	mu.Lock()
	spillsAfterFastFail := len(createdTempPaths)
	mu.Unlock()
	if spillsAfterFastFail != spillsBeforeFastFail {
		t.Fatalf("fast-fail on honest SizeBytes > maxBytes must not spill to disk: before=%d after=%d", spillsBeforeFastFail, spillsAfterFastFail)
	}

	// 1b. Unknown/spoofed SizeBytes=0 oversized stream caught during second io.Copy into temp file -> ErrObjectTooLarge + temp file removed.
	unknownSizePriv := &customGetReaderStore{
		Store: priv,
		getFn: func(_ context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
			return io.NopCloser(bytes.NewReader(oversized)), ObjectMeta{
				Key:         key,
				ContentType: "application/octet-stream",
				SizeBytes:   0, // unknown streaming length
			}, nil
		},
	}
	unknownScoped, err := NewScopedStore(pub, unknownSizePriv)
	if err != nil {
		t.Fatalf("NewScopedStore(unknownSize): %v", err)
	}
	unknownScoped.spoolThreshold = 16
	unknownScoped.createTemp = scoped.createTemp
	if _, err := unknownScoped.Promote(ctx, "private/stage/oversized-stream.bin", "public/live/oversized-stream.bin", ""); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge on spooled stream overflow, got %v", err)
	}

	// 1c. Unknown/spoofed SizeBytes=0 with maxBytes <= spoolThreshold caught in-memory (n > maxBytes) without spilling.
	smallPub, _ := NewMemoryStore(WithMaxObjectBytes(16))
	smallScoped, err := NewScopedStore(smallPub, unknownSizePriv)
	if err != nil {
		t.Fatalf("NewScopedStore(smallPub): %v", err)
	}
	smallScoped.spoolThreshold = 32
	smallScoped.createTemp = scoped.createTemp
	mu.Lock()
	spillsBeforeInMem := len(createdTempPaths)
	mu.Unlock()
	if _, err := smallScoped.Promote(ctx, "private/stage/inmem-overflow.bin", "public/live/inmem-overflow.bin", ""); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge on in-memory overflow, got %v", err)
	}
	mu.Lock()
	spillsAfterInMem := len(createdTempPaths)
	mu.Unlock()
	if spillsAfterInMem != spillsBeforeInMem {
		t.Fatalf("in-memory overflow must not spill to disk: before=%d after=%d", spillsBeforeInMem, spillsAfterInMem)
	}

	// Verify every temp file created during spilling was cleanly deleted from disk.
	mu.Lock()
	paths := append([]string(nil), createdTempPaths...)
	mu.Unlock()
	if len(paths) < 3 {
		t.Fatalf("expected at least 3 temp-file spills, got %d", len(paths))
	}
	for _, p := range paths {
		if _, statErr := os.Stat(p); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("spooled temp file leaked on disk: %s (statErr=%v)", p, statErr)
		}
	}

	// 2. Inject failure branches in spillPromoteToTemp (createTemp, Write, second io.Copy, Seek).
	simCreateErr := errors.New("createTemp failed")
	simWriteErr := errors.New("temp write failed")
	simCopyErr := errors.New("stream read failed after spill")
	simSeekErr := errors.New("temp seek failed")

	if _, err := priv.Put(ctx, PutInput{
		Key:         "private/stage/err.bin",
		ContentType: "application/octet-stream",
		Body:        bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("priv.Put(err): %v", err)
	}

	scoped.createTemp = func(string, string) (promoteSpoolFile, error) { return nil, simCreateErr }
	if _, err := scoped.Promote(ctx, "private/stage/err.bin", "public/live/e1.bin", wantHex); !errors.Is(err, simCreateErr) {
		t.Fatalf("expected simCreateErr, got %v", err)
	}

	wf := &fakeSpoolFile{name: "nonexistent-write", writeErr: simWriteErr}
	scoped.createTemp = func(string, string) (promoteSpoolFile, error) { return wf, nil }
	if _, err := scoped.Promote(ctx, "private/stage/err.bin", "public/live/e2.bin", wantHex); !errors.Is(err, simWriteErr) || !wf.closed {
		t.Fatalf("expected simWriteErr with closed temp file, got err=%v closed=%v", err, wf.closed)
	}

	sf := &fakeSpoolFile{name: "nonexistent-seek", seekErr: simSeekErr}
	scoped.createTemp = func(string, string) (promoteSpoolFile, error) { return sf, nil }
	if _, err := scoped.Promote(ctx, "private/stage/err.bin", "public/live/e3.bin", wantHex); !errors.Is(err, simSeekErr) || !sf.closed {
		t.Fatalf("expected simSeekErr with closed temp file, got err=%v closed=%v", err, sf.closed)
	}

	// Stream fails mid-body AFTER spilling initial bytes into temp file.
	copyFailPriv := &customGetReaderStore{
		Store: priv,
		getFn: func(_ context.Context, key string) (io.ReadCloser, ObjectMeta, error) {
			return &chunkErrReader{
				chunks: [][]byte{bytes.Repeat([]byte("A"), 20)},
				err:    simCopyErr,
			}, ObjectMeta{Key: key, ContentType: "application/octet-stream"}, nil
		},
	}
	copyFailScoped, _ := NewScopedStore(pub, copyFailPriv)
	copyFailScoped.spoolThreshold = 16
	cf := &fakeSpoolFile{name: "nonexistent-copy"}
	copyFailScoped.createTemp = func(string, string) (promoteSpoolFile, error) { return cf, nil }
	if _, err := copyFailScoped.Promote(ctx, "private/stage/chunk.bin", "public/live/e4.bin", wantHex); !errors.Is(err, simCopyErr) || !cf.closed {
		t.Fatalf("expected simCopyErr with closed temp file, got err=%v closed=%v", err, cf.closed)
	}

	// 3. Concurrent spooled Promote calls under -race.
	scoped.createTemp = defaultCreatePromoteTemp
	var wg sync.WaitGroup
	for i := range 8 {
		src := "private/stage/conc-" + string(rune('a'+i)) + ".bin"
		dst := "public/live/conc-" + string(rune('a'+i)) + ".bin"
		_, _ = priv.Put(ctx, PutInput{Key: src, ContentType: "application/octet-stream", Body: bytes.NewReader(payload)})
		wg.Add(1)
		go func(srcKey, dstKey string) {
			defer wg.Done()
			if _, err := scoped.Promote(ctx, srcKey, dstKey, wantHex); err != nil {
				t.Errorf("concurrent spooled Promote(%s): %v", srcKey, err)
			}
		}(src, dst)
	}
	wg.Wait()
}
