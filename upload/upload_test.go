// SPDX-License-Identifier: MIT

package upload

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	validPNGPayload  = append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("fake-png-ihdr-body")...)
	validJPEGPayload = append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, []byte("fake-jpeg-exif-body")...)
	validPDFPayload  = []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
)

type fakeStoredObject struct {
	contentType string
	data        []byte
}

type fakeObjectStore struct {
	mu                sync.RWMutex
	objects           map[string]fakeStoredObject
	supportsPost      bool
	postZeroExpiry    bool
	putZeroExpiry     bool
	postErr           error
	putPresignErr     error
	putErr            error
	getErr            error
	failRead          bool
	readErr           error
	deleteErrByKey    map[string]error
	deleteErr         error
	promoteErr        error
	promoteKeepSrc    bool
	presignPostCalls  int
	presignPutCalls   int
	presignCCPutCalls int
	lastCacheControl  string
	ccPresignErr      error
	ccPromoteErr      error
	statErr           error
	statOverrideSize  int64
	getCalls          int
}

func newFakeObjectStore(supportsPost bool) *fakeObjectStore {
	return &fakeObjectStore{
		objects:        make(map[string]fakeStoredObject),
		supportsPost:   supportsPost,
		deleteErrByKey: make(map[string]error),
	}
}

func (f *fakeObjectStore) seed(key, contentType string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = fakeStoredObject{
		contentType: contentType,
		data:        append([]byte(nil), data...),
	}
}

func (f *fakeObjectStore) exists(key string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	_, ok := f.objects[key]
	return ok
}

func (f *fakeObjectStore) bytesOf(key string) ([]byte, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	obj, ok := f.objects[key]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), obj.data...), true
}

func (f *fakeObjectStore) Put(ctx context.Context, key, contentType string, body io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.putErr != nil {
		return f.putErr
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.objects[key] = fakeStoredObject{contentType: contentType, data: data}
	f.mu.Unlock()
	return nil
}

func (f *fakeObjectStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.getCalls++
	f.mu.Unlock()
	if f.getErr != nil {
		return nil, f.getErr
	}
	f.mu.RLock()
	obj, ok := f.objects[key]
	f.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	if f.failRead {
		return io.NopCloser(errReader{err: f.readErr}), nil
	}
	return io.NopCloser(bytes.NewReader(append([]byte(nil), obj.data...))), nil
}

func (f *fakeObjectStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.deleteErrByKey[key]; ok {
		return err
	}
	if f.deleteErr != nil {
		return f.deleteErr
	}
	if _, ok := f.objects[key]; !ok {
		return ErrNotFound
	}
	delete(f.objects, key)
	return nil
}

func (f *fakeObjectStore) Promote(ctx context.Context, srcKey, dstKey, expectedSHA256 string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.promoteErr != nil {
		return f.promoteErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	src, ok := f.objects[srcKey]
	if !ok {
		return ErrNotFound
	}
	if expectedSHA256 != "" {
		actual := sha256Hex(src.data)
		if subtle.ConstantTimeCompare([]byte(actual), []byte(strings.ToLower(expectedSHA256))) != 1 {
			return ErrHashMismatch
		}
	}
	f.objects[dstKey] = fakeStoredObject{
		contentType: src.contentType,
		data:        append([]byte(nil), src.data...),
	}
	if !f.promoteKeepSrc {
		delete(f.objects, srcKey)
	}
	return nil
}

func (f *fakeObjectStore) SupportsPresignPost() bool {
	return f.supportsPost
}

func (f *fakeObjectStore) PresignPost(ctx context.Context, key, contentType string, minBytes, maxBytes int64, ttl time.Duration) (PresignedPost, error) {
	if err := ctx.Err(); err != nil {
		return PresignedPost{}, err
	}
	f.mu.Lock()
	f.presignPostCalls++
	f.mu.Unlock()
	if f.postErr != nil {
		return PresignedPost{}, f.postErr
	}
	exp := time.Now().UTC().Add(ttl)
	if f.postZeroExpiry {
		exp = time.Time{}
	}
	return PresignedPost{
		URL: "https://s3.example.test/bucket",
		Fields: map[string]string{
			"key":          key,
			"Content-Type": contentType,
			"min-bytes":    fmt.Sprintf("%d", minBytes),
			"max-bytes":    fmt.Sprintf("%d", maxBytes),
		},
		ExpiresAt: exp,
	}, nil
}

func (f *fakeObjectStore) PresignPutWithLength(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedPut, error) {
	if err := ctx.Err(); err != nil {
		return PresignedPut{}, err
	}
	f.mu.Lock()
	f.presignPutCalls++
	f.mu.Unlock()
	if f.putPresignErr != nil {
		return PresignedPut{}, f.putPresignErr
	}
	exp := time.Now().UTC().Add(ttl)
	if f.putZeroExpiry {
		exp = time.Time{}
	}
	return PresignedPut{
		URL: "https://r2.example.test/" + key,
		Headers: map[string]string{
			"Content-Type":   contentType,
			"Content-Length": fmt.Sprintf("%d", contentLength),
		},
		ExpiresAt: exp,
	}, nil
}

// capableObjectStore adds optional ObjectStatter, CacheControlPresigner, and
// CacheControlObjectStore interfaces atop fakeObjectStore.
type capableObjectStore struct {
	*fakeObjectStore
}

func (c *capableObjectStore) StatSize(ctx context.Context, key string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if c.statErr != nil {
		return 0, c.statErr
	}
	if c.statOverrideSize > 0 {
		return c.statOverrideSize, nil
	}
	c.mu.RLock()
	obj, ok := c.objects[key]
	c.mu.RUnlock()
	if !ok {
		return 0, ErrNotFound
	}
	return int64(len(obj.data)), nil
}

func (c *capableObjectStore) PresignPutWithCacheControl(ctx context.Context, key, contentType string, contentLength int64, cacheControl string, ttl time.Duration) (PresignedPut, error) {
	if err := ctx.Err(); err != nil {
		return PresignedPut{}, err
	}
	c.mu.Lock()
	c.presignCCPutCalls++
	c.lastCacheControl = cacheControl
	c.mu.Unlock()
	if c.ccPresignErr != nil {
		return PresignedPut{}, c.ccPresignErr
	}
	put, err := c.PresignPutWithLength(ctx, key, contentType, contentLength, ttl)
	if err != nil {
		return PresignedPut{}, err
	}
	put.Headers["Cache-Control"] = cacheControl
	return put, nil
}

func (c *capableObjectStore) PromoteWithCacheControl(ctx context.Context, srcKey, dstKey, expectedSHA256, cacheControl string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.lastCacheControl = cacheControl
	c.mu.Unlock()
	if c.ccPromoteErr != nil {
		return c.ccPromoteErr
	}
	return c.Promote(ctx, srcKey, dstKey, expectedSHA256)
}

// putOnlyObjectStore intentionally does NOT implement PostPresigner.
type putOnlyObjectStore struct {
	inner *fakeObjectStore
}

func (p *putOnlyObjectStore) Put(ctx context.Context, key, contentType string, body io.Reader) error {
	return p.inner.Put(ctx, key, contentType, body)
}
func (p *putOnlyObjectStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	return p.inner.Get(ctx, key)
}
func (p *putOnlyObjectStore) Delete(ctx context.Context, key string) error {
	return p.inner.Delete(ctx, key)
}
func (p *putOnlyObjectStore) Promote(ctx context.Context, srcKey, dstKey, expectedSHA256 string) error {
	return p.inner.Promote(ctx, srcKey, dstKey, expectedSHA256)
}
func (p *putOnlyObjectStore) PresignPutWithLength(ctx context.Context, key, contentType string, contentLength int64, ttl time.Duration) (PresignedPut, error) {
	return p.inner.PresignPutWithLength(ctx, key, contentType, contentLength, ttl)
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type faultStore struct {
	Store
	createErr       error
	getErr          error
	transitionErr   error
	listExpiredErr  error
	listOrphanedErr error
	deleteErr       error
	onTransition    func(id string, from, to Status) error
	customOrphans   []Record
}

func (f *faultStore) Create(ctx context.Context, record Record) error {
	if f.createErr != nil {
		return f.createErr
	}
	return f.Store.Create(ctx, record)
}

func (f *faultStore) Get(ctx context.Context, id string) (Record, error) {
	if f.getErr != nil {
		return Record{}, f.getErr
	}
	return f.Store.Get(ctx, id)
}

func (f *faultStore) Transition(ctx context.Context, id string, from, to Status, patch TransitionPatch) (Record, error) {
	if f.onTransition != nil {
		if err := f.onTransition(id, from, to); err != nil {
			return Record{}, err
		}
	}
	if f.transitionErr != nil {
		return Record{}, f.transitionErr
	}
	return f.Store.Transition(ctx, id, from, to, patch)
}

func (f *faultStore) ListExpired(ctx context.Context, before time.Time, limit int) ([]Record, error) {
	if f.listExpiredErr != nil {
		return nil, f.listExpiredErr
	}
	return f.Store.ListExpired(ctx, before, limit)
}

func (f *faultStore) ListOrphaned(ctx context.Context, before time.Time, limit int) ([]Record, error) {
	if f.listOrphanedErr != nil {
		return nil, f.listOrphanedErr
	}
	if f.customOrphans != nil {
		return append([]Record(nil), f.customOrphans...), nil
	}
	return f.Store.ListOrphaned(ctx, before, limit)
}

func (f *faultStore) Delete(ctx context.Context, id string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	return f.Store.Delete(ctx, id)
}

func TestStatusAndStateMachine(t *testing.T) {
	validStatuses := []Status{StatusPending, StatusScanning, StatusClean, StatusQuarantined, StatusRejected, StatusDeleted}
	for _, s := range validStatuses {
		if !s.Valid() {
			t.Fatalf("expected status %q to be valid", s)
		}
		if got := s.IsTerminal(); got != (s == StatusDeleted) {
			t.Fatalf("status %q IsTerminal = %v, want %v", s, got, s == StatusDeleted)
		}
	}
	if Status("unknown").Valid() {
		t.Fatal("expected unknown status to be invalid")
	}

	allowed := [][2]Status{
		{StatusPending, StatusScanning},
		{StatusPending, StatusClean},
		{StatusPending, StatusRejected},
		{StatusPending, StatusDeleted},
		{StatusScanning, StatusClean},
		{StatusScanning, StatusQuarantined},
		{StatusScanning, StatusDeleted},
		{StatusClean, StatusDeleted},
		{StatusQuarantined, StatusDeleted},
		{StatusRejected, StatusDeleted},
	}
	for _, pair := range allowed {
		if !CanTransition(pair[0], pair[1]) {
			t.Fatalf("expected transition %s -> %s to be allowed", pair[0], pair[1])
		}
	}

	disallowed := [][2]Status{
		{StatusPending, StatusQuarantined},
		{StatusScanning, StatusPending},
		{StatusClean, StatusScanning},
		{StatusDeleted, StatusPending},
		{StatusDeleted, StatusDeleted},
		{Status("bogus"), StatusClean},
	}
	for _, pair := range disallowed {
		if CanTransition(pair[0], pair[1]) {
			t.Fatalf("expected transition %s -> %s to be disallowed", pair[0], pair[1])
		}
	}
}

func TestHelpersAndPorts(t *testing.T) {
	if ext := extForMIME("application/octet-stream"); ext != ".bin" {
		t.Fatalf("expected .bin fallback, got %q", ext)
	}
	if ext := extForMIME("image/png"); ext != ".png" {
		t.Fatalf("expected .png, got %q", ext)
	}

	if _, err := sanitizeFilename(""); !errors.Is(err, ErrInvalidFilename) {
		t.Fatalf("expected ErrInvalidFilename for empty name, got %v", err)
	}
	if _, err := sanitizeFilename(strings.Repeat("a", 256)); !errors.Is(err, ErrInvalidFilename) {
		t.Fatalf("expected ErrInvalidFilename for oversized name, got %v", err)
	}
	if _, err := sanitizeFilename("../secret.png"); !errors.Is(err, ErrInvalidFilename) {
		t.Fatalf("expected ErrInvalidFilename for traversal, got %v", err)
	}
	if _, err := sanitizeFilename("dir/file.png"); !errors.Is(err, ErrInvalidFilename) {
		t.Fatalf("expected ErrInvalidFilename for slash, got %v", err)
	}
	if _, err := sanitizeFilename("file\u202ename.png"); !errors.Is(err, ErrInvalidFilename) {
		t.Fatalf("expected ErrInvalidFilename for bidi rune, got %v", err)
	}
	if _, err := sanitizeFilename(string([]byte{0xff, 0xfe})); !errors.Is(err, ErrInvalidFilename) {
		t.Fatalf("expected ErrInvalidFilename for invalid UTF-8, got %v", err)
	}
	gotName, err := sanitizeFilename("  invoice-2026.pdf  ")
	if err != nil || gotName != "invoice-2026.pdf" {
		t.Fatalf("expected clean filename, got (%q, %v)", gotName, err)
	}

	badKeys := []string{"", "/leading", "trailing/", "a//b", "a/./b", "a/../b", "a\\b", "a?b", "a#b", "a%2eb", "a b", "a\x00b", "a\nb", string([]byte{0xff})}
	for _, bk := range badKeys {
		if err := validateKeyPath(bk); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for key %q, got %v", bk, err)
		}
	}
	if err := validateKeySegment("a/b"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for multi-segment id, got %v", err)
	}
	if !isPublicPrefix("public") || !isPublicPrefix("PUBLIC/uploads") || isPublicPrefix("private/uploads") {
		t.Fatal("unexpected isPublicPrefix result")
	}
	if got := sanitizeReason("  \x00\u202e  ", "fallback"); got != "fallback" {
		t.Fatalf("expected fallback reason, got %q", got)
	}
	if got := sanitizeReason(strings.Repeat("x", maxReasonBytes+50), "fallback"); len(got) != maxReasonBytes {
		t.Fatalf("expected capped reason length %d, got %d", maxReasonBytes, len(got))
	}
	if err := validateFilenameForMIME("README", "text/plain"); err != nil {
		t.Fatalf("expected extensionless filename allowed, got %v", err)
	}
	if err := validateFilenameForMIME("evil.html", "image/png"); !errors.Is(err, ErrInvalidFilename) {
		t.Fatalf("expected ErrInvalidFilename for dangerous extension, got %v", err)
	}
	if err := validateFilenameForMIME("spoof.pdf", "image/png"); !errors.Is(err, ErrInvalidMIME) {
		t.Fatalf("expected ErrInvalidMIME for conflicting extension, got %v", err)
	}

	if _, err := normalizeExpectedSHA256("short"); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch for short hash, got %v", err)
	}
	if _, err := normalizeExpectedSHA256(strings.Repeat("z", 64)); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch for non-hex hash, got %v", err)
	}
	upperHash := strings.ToUpper(sha256Hex(validPNGPayload))
	normHash, err := normalizeExpectedSHA256(" " + upperHash + " ")
	if err != nil || normHash != strings.ToLower(upperHash) {
		t.Fatalf("expected normalized hash, got (%q, %v)", normHash, err)
	}

	var nilHold LegalHoldCheckerFunc
	held, err := nilHold.HasLegalHold(context.Background(), Record{})
	if !held || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected nil LegalHoldCheckerFunc to fail closed, got (%v, %v)", held, err)
	}
	okHold := LegalHoldCheckerFunc(func(_ context.Context, _ Record) (bool, error) { return false, nil })
	held, err = okHold.HasLegalHold(context.Background(), Record{})
	if held || err != nil {
		t.Fatalf("expected okHold (false, nil), got (%v, %v)", held, err)
	}

	var nilScanner AVScannerFunc
	if _, err := nilScanner.Scan(context.Background(), strings.NewReader("x")); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig from nil AVScannerFunc, got %v", err)
	}
	okScanner := AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
		return AVVerdict{Clean: true}, nil
	})
	v, err := okScanner.Scan(context.Background(), strings.NewReader("x"))
	if err != nil || !v.Clean {
		t.Fatalf("expected clean verdict, got (%+v, %v)", v, err)
	}
}

func TestMemoryStoreCRUDOrderingAndConcurrency(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	if err := store.Create(canceledCtx, Record{ID: "r1", Status: StatusPending}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Create, got %v", err)
	}
	if _, err := store.Get(canceledCtx, "r1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Get, got %v", err)
	}
	if _, err := store.Transition(canceledCtx, "r1", StatusPending, StatusClean, TransitionPatch{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Transition, got %v", err)
	}
	if _, err := store.ListExpired(canceledCtx, base, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on ListExpired, got %v", err)
	}
	if _, err := store.ListOrphaned(canceledCtx, base, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on ListOrphaned, got %v", err)
	}
	if err := store.Delete(canceledCtx, "r1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on Delete, got %v", err)
	}

	if err := store.Create(ctx, Record{ID: "", Status: StatusPending}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on empty ID, got %v", err)
	}
	if err := store.Create(ctx, Record{ID: "bad", Status: Status("invalid")}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on invalid status, got %v", err)
	}
	if _, err := store.Get(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := store.Transition(ctx, "missing", StatusPending, StatusClean, TransitionPatch{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on Transition, got %v", err)
	}
	if _, err := store.Transition(ctx, "missing", StatusDeleted, StatusPending, TransitionPatch{}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState on invalid transition, got %v", err)
	}
	if err := store.Delete(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on Delete, got %v", err)
	}

	// Duplicate ID check + non-UTC timestamp normalization.
	ist := time.FixedZone("IST", 5*3600+30*60)
	r1 := Record{ID: "u1", Status: StatusPending, CreatedAt: base.In(ist), UpdatedAt: base.In(ist), ExpiresAt: base.Add(time.Minute).In(ist)}
	if err := store.Create(ctx, r1); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if err := store.Create(ctx, r1); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState on duplicate ID, got %v", err)
	}
	got, err := store.Get(ctx, "u1")
	if err != nil || got.CreatedAt.Location() != time.UTC {
		t.Fatalf("expected UTC normalized record, got (%+v, %v)", got, err)
	}
	if _, err := store.Transition(ctx, "u1", StatusScanning, StatusClean, TransitionPatch{}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState on mismatched from status, got %v", err)
	}

	// Deterministic ordering & tie-breaking for ListExpired and ListOrphaned.
	expiredFixtures := []Record{
		{ID: "e-b", Status: StatusPending, CreatedAt: base, UpdatedAt: base, ExpiresAt: base},
		{ID: "e-a", Status: StatusPending, CreatedAt: base, UpdatedAt: base, ExpiresAt: base},
		{ID: "e-early-created", Status: StatusPending, CreatedAt: base.Add(-time.Second), UpdatedAt: base, ExpiresAt: base},
		{ID: "e-earlier-exp", Status: StatusPending, CreatedAt: base.Add(time.Second), UpdatedAt: base, ExpiresAt: base.Add(-time.Minute)},
	}
	for _, r := range expiredFixtures {
		if err := store.Create(ctx, r); err != nil {
			t.Fatalf("Create %s: %v", r.ID, err)
		}
	}
	expList, err := store.ListExpired(ctx, base, 2)
	if err != nil || len(expList) != 2 || expList[0].ID != "e-earlier-exp" || expList[1].ID != "e-early-created" {
		t.Fatalf("unexpected ListExpired(limit=2): %+v, err=%v", expList, err)
	}
	expAll, err := store.ListExpired(ctx, base, 0)
	if err != nil || len(expAll) != 4 || expAll[2].ID != "e-a" || expAll[3].ID != "e-b" {
		t.Fatalf("unexpected ListExpired(default): %+v, err=%v", expAll, err)
	}

	orphanFixtures := []Record{
		{ID: "o-b", Status: StatusRejected, CreatedAt: base, UpdatedAt: base},
		{ID: "o-a", Status: StatusQuarantined, CreatedAt: base, UpdatedAt: base},
		{ID: "o-early-created", Status: StatusDeleted, CreatedAt: base.Add(-time.Second), UpdatedAt: base},
		{ID: "o-earlier-upd", Status: StatusClean, CreatedAt: base, UpdatedAt: base.Add(-time.Minute), ExpiresAt: base.Add(-time.Second)},
		{ID: "o-live-clean", Status: StatusClean, CreatedAt: base, UpdatedAt: base},
		{ID: "o-scanning", Status: StatusScanning, CreatedAt: base, UpdatedAt: base},
	}
	for _, r := range orphanFixtures {
		if err := store.Create(ctx, r); err != nil {
			t.Fatalf("Create %s: %v", r.ID, err)
		}
	}
	orphLimited, err := store.ListOrphaned(ctx, base, 2)
	if err != nil || len(orphLimited) != 2 || orphLimited[0].ID != "o-earlier-upd" || orphLimited[1].ID != "o-early-created" {
		t.Fatalf("unexpected ListOrphaned(limit=2): %+v, err=%v", orphLimited, err)
	}
	orphAll, err := store.ListOrphaned(ctx, base, 0)
	if err != nil || len(orphAll) != 4 || orphAll[2].ID != "o-a" || orphAll[3].ID != "o-b" {
		t.Fatalf("unexpected ListOrphaned(default): %+v, err=%v", orphAll, err)
	}

	// Concurrent CAS transitions: exactly one goroutine must win.
	var wg sync.WaitGroup
	var wins int
	var mu sync.Mutex
	zeroTime := time.Time{}
	for i := range 16 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, trErr := store.Transition(ctx, "u1", StatusPending, StatusClean, TransitionPatch{
				FinalKey:     fmt.Sprintf("private/uploads/u1-%d.png", n),
				DetectedMIME: "image/png",
				SizeBytes:    128,
				SHA256:       sha256Hex(validPNGPayload),
				ExpiresAt:    &zeroTime,
				UpdatedAt:    base.Add(2 * time.Minute),
			})
			if trErr == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("expected exactly 1 winning concurrent Transition, got %d", wins)
	}

	if err := store.Delete(ctx, "u1"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := store.Get(ctx, "u1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Delete, got %v", err)
	}

	// Ensure fakeObjectStore maps clone cleanly (unused import guard check).
	cloned := maps.Clone(map[string]string{"k": "v"})
	if cloned["k"] != "v" {
		t.Fatal("unexpected map clone")
	}
}
