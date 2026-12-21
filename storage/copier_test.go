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
	if err == nil && s.overrideBytes > 0 {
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
