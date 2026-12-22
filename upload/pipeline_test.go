// SPDX-License-Identifier: MIT

package upload

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/fileguard"
)

func TestNewPipelineValidation(t *testing.T) {
	store := NewMemoryStore()
	objs := newFakeObjectStore(true)
	validPolicy := Policy{AllowedMIMEs: []string{"image/png", "IMAGE/PNG", "application/pdf"}}

	cases := []struct {
		name string
		cfg  PipelineConfig
	}{
		{name: "nil store", cfg: PipelineConfig{Objects: objs, Policy: validPolicy}},
		{name: "nil objects", cfg: PipelineConfig{Store: store, Policy: validPolicy}},
		{name: "negative max size", cfg: PipelineConfig{Store: store, Objects: objs, Policy: Policy{AllowedMIMEs: []string{"image/png"}, MaxSizeBytes: -1}}},
		{name: "maxint64 max size", cfg: PipelineConfig{Store: store, Objects: objs, Policy: Policy{AllowedMIMEs: []string{"image/png"}, MaxSizeBytes: math.MaxInt64}}},
		{name: "negative stage ttl", cfg: PipelineConfig{Store: store, Objects: objs, Policy: Policy{AllowedMIMEs: []string{"image/png"}, StageTTL: -time.Second}}},
		{name: "negative retention ttl", cfg: PipelineConfig{Store: store, Objects: objs, Policy: Policy{AllowedMIMEs: []string{"image/png"}, RetentionTTL: -time.Second}}},
		{name: "invalid staging prefix", cfg: PipelineConfig{Store: store, Objects: objs, Policy: Policy{AllowedMIMEs: []string{"image/png"}, StagingPrefix: "../bad"}}},
		{name: "public staging prefix", cfg: PipelineConfig{Store: store, Objects: objs, Policy: Policy{AllowedMIMEs: []string{"image/png"}, StagingPrefix: "public/staging"}}},
		{name: "invalid final prefix", cfg: PipelineConfig{Store: store, Objects: objs, Policy: Policy{AllowedMIMEs: []string{"image/png"}, FinalPrefix: "/leading"}}},
		{name: "overlapping prefixes", cfg: PipelineConfig{Store: store, Objects: objs, Policy: Policy{AllowedMIMEs: []string{"image/png"}, StagingPrefix: "private/uploads", FinalPrefix: "private/uploads/final"}}},
		{name: "empty allowed MIMEs", cfg: PipelineConfig{Store: store, Objects: objs, Policy: Policy{}}},
		{name: "malformed MIME", cfg: PipelineConfig{Store: store, Objects: objs, Policy: Policy{AllowedMIMEs: []string{"not-a-mime"}}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewPipeline(tc.cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig, got %v", err)
			}
		})
	}

	p, err := NewPipeline(PipelineConfig{Store: store, Objects: objs, Policy: validPolicy})
	if err != nil {
		t.Fatalf("NewPipeline failed: %v", err)
	}
	if len(p.policy.AllowedMIMEs) != 2 {
		t.Fatalf("expected deduplicated 2 MIMEs, got %v", p.policy.AllowedMIMEs)
	}
}

func TestPipelineStagePresignPostAndR2PutFallbacks(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)

	t.Run("S3 POST policy selected when supported", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		objs.postZeroExpiry = true
		p, err := NewPipeline(PipelineConfig{
			Store:   store,
			Objects: objs,
			Policy:  Policy{AllowedMIMEs: []string{"image/png"}, MaxSizeBytes: 1024},
			Clock:   func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewPipeline: %v", err)
		}

		res, err := p.Stage(ctx, StageRequest{
			OwnerID:      "user-1",
			TenantID:     "tenant-a",
			Filename:     "avatar.png",
			DeclaredMIME: "image/png; charset=binary",
			SizeBytes:    256,
		})
		if err != nil {
			t.Fatalf("Stage failed: %v", err)
		}
		if res.Method != PresignPOST || res.URL == "" || res.Fields["key"] != res.Record.StagingKey {
			t.Fatalf("unexpected POST StageResult: %+v", res)
		}
		if !res.ExpiresAt.Equal(now.Add(DefaultStageTTL)) {
			t.Fatalf("expected default expiry %v, got %v", now.Add(DefaultStageTTL), res.ExpiresAt)
		}
		if res.Record.Status != StatusPending || res.Record.TenantID != "tenant-a" {
			t.Fatalf("unexpected staged record: %+v", res.Record)
		}
	})

	t.Run("R2 fallback to PresignPutWithLength when SupportsPresignPost is false", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(false)
		objs.putZeroExpiry = true
		p, err := NewPipeline(PipelineConfig{
			Store:       store,
			Objects:     objs,
			Policy:      Policy{AllowedMIMEs: []string{"image/png"}, MaxSizeBytes: 1024},
			Clock:       func() time.Time { return now },
			IDGenerator: func() (string, error) { return "id-r2-1", nil },
		})
		if err != nil {
			t.Fatalf("NewPipeline: %v", err)
		}

		res, err := p.Stage(ctx, StageRequest{
			OwnerID:      "user-1",
			Filename:     "photo.png",
			DeclaredMIME: "image/png",
			SizeBytes:    512,
		})
		if err != nil {
			t.Fatalf("Stage failed: %v", err)
		}
		if res.Method != PresignPUT || res.Headers["Content-Length"] != "512" || objs.presignPostCalls != 0 {
			t.Fatalf("expected PUT fallback without POST call, got %+v (postCalls=%d)", res, objs.presignPostCalls)
		}
		if res.Record.StagingKey != "private/staging/id-r2-1.png" {
			t.Fatalf("unexpected staging key: %s", res.Record.StagingKey)
		}
	})

	t.Run("Fallback to PUT when PresignPost returns ErrUnsupportedOperation", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		objs.postErr = ErrUnsupportedOperation
		p, err := NewPipeline(PipelineConfig{
			Store:   store,
			Objects: objs,
			Policy:  Policy{AllowedMIMEs: []string{"image/png"}},
		})
		if err != nil {
			t.Fatalf("NewPipeline: %v", err)
		}
		res, err := p.Stage(ctx, StageRequest{
			OwnerID:      "user-1",
			Filename:     "photo.png",
			DeclaredMIME: "image/png",
			SizeBytes:    64,
		})
		if err != nil || res.Method != PresignPUT {
			t.Fatalf("expected fallback to PUT on ErrUnsupportedOperation, got (%+v, %v)", res, err)
		}
	})

	t.Run("Non-PostPresigner backend uses PresignPutWithLength directly", func(t *testing.T) {
		store := NewMemoryStore()
		inner := newFakeObjectStore(true)
		p, err := NewPipeline(PipelineConfig{
			Store:   store,
			Objects: &putOnlyObjectStore{inner: inner},
			Policy:  Policy{AllowedMIMEs: []string{"image/png"}},
		})
		if err != nil {
			t.Fatalf("NewPipeline: %v", err)
		}
		res, err := p.Stage(ctx, StageRequest{
			OwnerID:      "user-1",
			Filename:     "photo.png",
			DeclaredMIME: "image/png",
			SizeBytes:    64,
		})
		if err != nil || res.Method != PresignPUT || inner.presignPutCalls != 1 {
			t.Fatalf("expected PUT on putOnlyObjectStore, got (%+v, %v)", res, err)
		}
	})

	t.Run("CacheControlPresigner binds private, no-store on staging PUT and falls back on unsupported", func(t *testing.T) {
		store := NewMemoryStore()
		capObjs := &capableObjectStore{fakeObjectStore: newFakeObjectStore(false)}
		p, err := NewPipeline(PipelineConfig{
			Store:   store,
			Objects: capObjs,
			Policy:  Policy{AllowedMIMEs: []string{"image/png"}},
		})
		if err != nil {
			t.Fatalf("NewPipeline: %v", err)
		}
		res, err := p.Stage(ctx, StageRequest{
			OwnerID: "user-1", Filename: "photo.png", DeclaredMIME: "image/png", SizeBytes: 64,
		})
		if err != nil || res.Method != PresignPUT || res.Headers["Cache-Control"] != QuarantineCacheControl {
			t.Fatalf("expected Cache-Control %q on staging PUT, got (%+v, %v)", QuarantineCacheControl, res, err)
		}

		// Fallback to PresignPutWithLength when ErrUnsupportedOperation is returned.
		capObjs.ccPresignErr = ErrUnsupportedOperation
		res2, err := p.Stage(ctx, StageRequest{
			OwnerID: "user-1", Filename: "photo.png", DeclaredMIME: "image/png", SizeBytes: 64,
		})
		if err != nil || res2.Method != PresignPUT {
			t.Fatalf("expected PUT fallback on ErrUnsupportedOperation, got (%+v, %v)", res2, err)
		}

		// Non-unsupported error propagates fail-closed.
		capObjs.ccPresignErr = errors.New("cc presign error")
		if _, err := p.Stage(ctx, StageRequest{
			OwnerID: "user-1", Filename: "photo.png", DeclaredMIME: "image/png", SizeBytes: 64,
		}); err == nil {
			t.Fatal("expected CacheControlPresigner error propagation")
		}
	})
}

func TestPipelineStageErrors(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	store := &faultStore{Store: NewMemoryStore()}
	objs := newFakeObjectStore(true)
	p, err := NewPipeline(PipelineConfig{
		Store:   store,
		Objects: objs,
		Policy:  Policy{AllowedMIMEs: []string{"image/png"}, MaxSizeBytes: 100},
	})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	if _, err := p.Stage(canceledCtx, StageRequest{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 10}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty owner, got %v", err)
	}
	if _, err := p.Stage(ctx, StageRequest{OwnerID: strings.Repeat("u", maxOwnerIDBytes+1), Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 10}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for oversized owner, got %v", err)
	}
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "u1", TenantID: "bad/tenant", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 10}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for invalid tenant, got %v", err)
	}
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "../a.png", DeclaredMIME: "image/png", SizeBytes: 10}); !errors.Is(err, ErrInvalidFilename) {
		t.Fatalf("expected ErrInvalidFilename, got %v", err)
	}
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "evil.exe", DeclaredMIME: "image/png", SizeBytes: 10}); !errors.Is(err, ErrInvalidFilename) {
		t.Fatalf("expected ErrInvalidFilename for dangerous extension, got %v", err)
	}
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "spoof.pdf", DeclaredMIME: "image/png", SizeBytes: 10}); !errors.Is(err, ErrInvalidMIME) {
		t.Fatalf("expected ErrInvalidMIME for mismatched extension, got %v", err)
	}
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.svg", DeclaredMIME: "image/svg+xml", SizeBytes: 10}); !errors.Is(err, ErrInvalidMIME) {
		t.Fatalf("expected ErrInvalidMIME, got %v", err)
	}
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 0}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for zero size, got %v", err)
	}
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 101}); !errors.Is(err, ErrSizeExceeded) {
		t.Fatalf("expected ErrSizeExceeded, got %v", err)
	}

	// IDGenerator error and unsafe ID segment.
	pBadIDGen, _ := NewPipeline(PipelineConfig{
		Store:       NewMemoryStore(),
		Objects:     objs,
		Policy:      Policy{AllowedMIMEs: []string{"image/png"}},
		IDGenerator: func() (string, error) { return "", errors.New("entropy down") },
	})
	if _, err := pBadIDGen.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 10}); err == nil {
		t.Fatal("expected IDGenerator error")
	}
	pUnsafeID, _ := NewPipeline(PipelineConfig{
		Store:       NewMemoryStore(),
		Objects:     objs,
		Policy:      Policy{AllowedMIMEs: []string{"image/png"}},
		IDGenerator: func() (string, error) { return "../escape", nil },
	})
	if _, err := pUnsafeID.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 10}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for unsafe generated id, got %v", err)
	}

	// PresignPost real error propagation.
	objs.postErr = errors.New("s3 down")
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 10}); err == nil {
		t.Fatal("expected PresignPost error")
	}
	objs.postErr = nil

	// PresignPut error propagation.
	objs.supportsPost = false
	objs.putPresignErr = errors.New("r2 sign failed")
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 10}); err == nil {
		t.Fatal("expected PresignPutWithLength error")
	}
	objs.putPresignErr = nil

	// Store.Create error propagation.
	store.createErr = errors.New("db unavailable")
	if _, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 10}); err == nil {
		t.Fatal("expected Store.Create error")
	}
}

func TestPipelineCompleteFlows(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	t.Run("Clean promotion without AV scan and with RetentionTTL", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		objs.promoteKeepSrc = true // exercises post-promote staging delete
		p, err := NewPipeline(PipelineConfig{
			Store:   store,
			Objects: objs,
			Policy: Policy{
				AllowedMIMEs: []string{"image/png"},
				RetentionTTL: 24 * time.Hour,
			},
			Clock: func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewPipeline: %v", err)
		}

		staged, err := p.Stage(ctx, StageRequest{
			OwnerID: "u1", TenantID: "t1", Filename: "pic.png", DeclaredMIME: "image/png", SizeBytes: int64(len(validPNGPayload)),
		})
		if err != nil {
			t.Fatalf("Stage: %v", err)
		}
		objs.seed(staged.Record.StagingKey, "image/png", validPNGPayload)

		done, err := p.Complete(ctx, CompleteRequest{
			UploadID:       staged.Record.ID,
			OwnerID:        "u1",
			TenantID:       "t1",
			ExpectedSHA256: sha256Hex(validPNGPayload),
		})
		if err != nil {
			t.Fatalf("Complete: %v", err)
		}
		if done.Status != StatusClean || done.DetectedMIME != "image/png" || done.SHA256 != sha256Hex(validPNGPayload) {
			t.Fatalf("unexpected completed record: %+v", done)
		}
		if !done.ExpiresAt.Equal(now.Add(24 * time.Hour)) {
			t.Fatalf("expected retention expiry, got %v", done.ExpiresAt)
		}
		if objs.exists(staged.Record.StagingKey) || !objs.exists(done.FinalKey) {
			t.Fatalf("expected staging deleted and final present (staging=%v final=%v)", objs.exists(staged.Record.StagingKey), objs.exists(done.FinalKey))
		}
	})

	t.Run("RequireAVScan transitions to StatusScanning and calls EnqueueScan", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(false)
		var enqueued Record
		p, err := NewPipeline(PipelineConfig{
			Store:   store,
			Objects: objs,
			Policy:  Policy{AllowedMIMEs: []string{"application/pdf"}, RequireAVScan: true},
			Clock:   func() time.Time { return now },
			EnqueueScan: func(_ context.Context, rec Record) error {
				enqueued = rec
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewPipeline: %v", err)
		}

		staged, err := p.Stage(ctx, StageRequest{
			OwnerID: "u2", Filename: "doc.pdf", DeclaredMIME: "application/pdf", SizeBytes: int64(len(validPDFPayload)),
		})
		if err != nil {
			t.Fatalf("Stage: %v", err)
		}
		objs.seed(staged.Record.StagingKey, "application/pdf", validPDFPayload)

		done, err := p.Complete(ctx, CompleteRequest{UploadID: staged.Record.ID, OwnerID: "u2"})
		if err != nil {
			t.Fatalf("Complete: %v", err)
		}
		if done.Status != StatusScanning || enqueued.ID != done.ID || !done.ExpiresAt.IsZero() {
			t.Fatalf("unexpected scanning record/enqueue: done=%+v enqueued=%+v", done, enqueued)
		}
	})

	t.Run("EnqueueScan error returns promoted StatusScanning record alongside error", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(false)
		p, _ := NewPipeline(PipelineConfig{
			Store:   store,
			Objects: objs,
			Policy:  Policy{AllowedMIMEs: []string{"application/pdf"}, RequireAVScan: true},
			EnqueueScan: func(_ context.Context, _ Record) error {
				return errors.New("outbox unavailable")
			},
		})
		staged, _ := p.Stage(ctx, StageRequest{
			OwnerID: "u2", Filename: "doc.pdf", DeclaredMIME: "application/pdf", SizeBytes: int64(len(validPDFPayload)),
		})
		objs.seed(staged.Record.StagingKey, "application/pdf", validPDFPayload)

		done, err := p.Complete(ctx, CompleteRequest{UploadID: staged.Record.ID, OwnerID: "u2"})
		if err == nil || done.Status != StatusScanning {
			t.Fatalf("expected updated StatusScanning record + enqueue error, got (%+v, %v)", done, err)
		}
	})

	t.Run("MetadataStripper strips EXIF and writes stripped payload", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		strippedJPEG := append([]byte{0xFF, 0xD8, 0xFF, 0xDB}, []byte("clean-jpeg")...)
		p, _ := NewPipeline(PipelineConfig{
			Store:   store,
			Objects: objs,
			Policy:  Policy{AllowedMIMEs: []string{"image/jpeg"}},
			MetadataStripper: func(_ []byte, mime string) ([]byte, error) {
				if mime != "image/jpeg" {
					t.Fatalf("unexpected mime %q", mime)
				}
				return strippedJPEG, nil
			},
		})
		staged, _ := p.Stage(ctx, StageRequest{
			OwnerID: "u3", Filename: "camera.jpg", DeclaredMIME: "image/jpeg", SizeBytes: int64(len(validJPEGPayload)),
		})
		objs.seed(staged.Record.StagingKey, "image/jpeg", validJPEGPayload)

		done, err := p.Complete(ctx, CompleteRequest{
			UploadID:       staged.Record.ID,
			OwnerID:        "u3",
			ExpectedSHA256: sha256Hex(validJPEGPayload),
		})
		if err != nil {
			t.Fatalf("Complete with stripper failed: %v", err)
		}
		if done.SHA256 != sha256Hex(strippedJPEG) || done.SizeBytes != int64(len(strippedJPEG)) {
			t.Fatalf("expected stripped SHA256 & size, got %+v", done)
		}
		gotBytes, ok := objs.bytesOf(done.FinalKey)
		if !ok || string(gotBytes) != string(strippedJPEG) || objs.exists(staged.Record.StagingKey) {
			t.Fatalf("expected stripped bytes at finalKey and staging deleted")
		}
	})
}

func TestPipelineCompleteRejectionsAndFailures(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	curNow := now

	newTestPipeline := func(store Store, objs ObjectStore, stripper MetadataStripper) *Pipeline {
		p, err := NewPipeline(PipelineConfig{
			Store:            store,
			Objects:          objs,
			Policy:           Policy{AllowedMIMEs: []string{"image/png", "image/jpeg"}, MaxSizeBytes: 64},
			Clock:            func() time.Time { return curNow },
			MetadataStripper: stripper,
		})
		if err != nil {
			t.Fatalf("NewPipeline: %v", err)
		}
		return p
	}

	t.Run("Request validation, ownership IDOR, state and expiry guards", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		p := newTestPipeline(store, objs, nil)

		if _, err := p.Complete(canceledCtx, CompleteRequest{UploadID: "x"}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: ""}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig, got %v", err)
		}
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: "x", ExpectedSHA256: "bad"}); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("expected ErrHashMismatch, got %v", err)
		}
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: "missing"}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}

		staged, _ := p.Stage(ctx, StageRequest{
			OwnerID: "owner-1", TenantID: "tenant-1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 10,
		})
		// Fail-closed ownership & tenant binding: omitted or mismatched owner/tenant returns ErrNotFound.
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: staged.Record.ID}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound for omitted owner/tenant, got %v", err)
		}
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: staged.Record.ID, OwnerID: "owner-2", TenantID: "tenant-1"}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound for owner mismatch, got %v", err)
		}
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: staged.Record.ID, OwnerID: "owner-1"}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound for omitted tenant on tenant-scoped record, got %v", err)
		}
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: staged.Record.ID, OwnerID: "owner-1", TenantID: "tenant-2"}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound for tenant mismatch, got %v", err)
		}

		// Tampered store records with unsafe ID/TenantID/StagingKey outside staging prefix.
		_ = store.Create(ctx, Record{ID: "../bad-id", OwnerID: "owner-1", StagingKey: "private/staging/x.png", Status: StatusPending})
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: "../bad-id", OwnerID: "owner-1"}); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for unsafe record ID, got %v", err)
		}
		_ = store.Create(ctx, Record{ID: "bad-tenant-rec", OwnerID: "owner-1", TenantID: "t/escape", StagingKey: "private/staging/t/escape/x.png", Status: StatusPending})
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: "bad-tenant-rec", OwnerID: "owner-1", TenantID: "t/escape"}); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for unsafe record TenantID, got %v", err)
		}
		_ = store.Create(ctx, Record{ID: "bad-key-rec", OwnerID: "owner-1", TenantID: "tenant-1", StagingKey: "private/uploads/other/secret.png", Status: StatusPending})
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: "bad-key-rec", OwnerID: "owner-1", TenantID: "tenant-1"}); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for tampered StagingKey prefix, got %v", err)
		}

		// Expired slot check.
		curNow = now.Add(DefaultStageTTL + time.Second)
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: staged.Record.ID, OwnerID: "owner-1", TenantID: "tenant-1"}); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for expired slot, got %v", err)
		}
		curNow = now

		// Non-pending status check.
		_, _ = store.Transition(ctx, staged.Record.ID, StatusPending, StatusRejected, TransitionPatch{UpdatedAt: now})
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: staged.Record.ID, OwnerID: "owner-1", TenantID: "tenant-1"}); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for non-pending record, got %v", err)
		}
	})

	t.Run("Staged read errors, pre-read ObjectStatter, oversize, SHA-256 mismatch, fileguard rejections", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		p := newTestPipeline(store, objs, nil)

		stageOne := func(mime string) Record {
			res, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "f.png", DeclaredMIME: mime, SizeBytes: 32})
			if err != nil {
				t.Fatalf("Stage: %v", err)
			}
			return res.Record
		}

		// Pre-read ObjectStatter rejects oversized object before calling Get, and propagates StatSize errors.
		capObjs := &capableObjectStore{fakeObjectStore: newFakeObjectStore(false)}
		pCap := newTestPipeline(store, capObjs, nil)
		rStat := func() Record {
			res, err := pCap.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "f.png", DeclaredMIME: "image/png", SizeBytes: 32})
			if err != nil {
				t.Fatalf("Stage: %v", err)
			}
			return res.Record
		}()
		capObjs.statErr = errors.New("head failed")
		if _, err := pCap.Complete(ctx, CompleteRequest{UploadID: rStat.ID, OwnerID: "u1"}); err == nil {
			t.Fatal("expected StatSize error")
		}
		capObjs.statErr = nil
		capObjs.seed(rStat.StagingKey, "image/png", validPNGPayload)
		capObjs.statOverrideSize = 999
		if _, err := pCap.Complete(ctx, CompleteRequest{UploadID: rStat.ID, OwnerID: "u1"}); !errors.Is(err, ErrSizeExceeded) {
			t.Fatalf("expected pre-read ErrSizeExceeded from StatSize, got %v", err)
		}
		if capObjs.getCalls != 0 || capObjs.exists(rStat.StagingKey) {
			t.Fatalf("expected 0 Get calls and staging deleted on StatSize oversize (getCalls=%d)", capObjs.getCalls)
		}
		capObjs.statOverrideSize = 0
		rStatOK, _ := pCap.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "f.png", DeclaredMIME: "image/png", SizeBytes: int64(len(validPNGPayload))})
		capObjs.seed(rStatOK.Record.StagingKey, "image/png", validPNGPayload)
		if _, err := pCap.Complete(ctx, CompleteRequest{UploadID: rStatOK.Record.ID, OwnerID: "u1"}); err != nil {
			t.Fatalf("expected StatSize happy path to succeed, got %v", err)
		}

		// Mid-stream context cancel in readBoundedPayload.
		midCtx, midCancel := context.WithCancel(ctx)
		midCancel()
		if _, err := readBoundedPayload(midCtx, strings.NewReader("abc"), 10); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from readBoundedPayload, got %v", err)
		}

		// Missing staged object.
		rMissing := stageOne("image/png")
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: rMissing.ID, OwnerID: "u1"}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound for missing staged object, got %v", err)
		}

		// Read error on staged object stream.
		objs.seed(rMissing.StagingKey, "image/png", validPNGPayload)
		objs.failRead = true
		objs.readErr = errors.New("broken pipe")
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: rMissing.ID, OwnerID: "u1"}); err == nil {
			t.Fatal("expected read error")
		}
		objs.failRead = false
		objs.readErr = nil

		// Oversized staged object (> MaxSizeBytes=64) -> rejected and staging deleted.
		rBig := stageOne("image/png")
		objs.seed(rBig.StagingKey, "image/png", append(append([]byte(nil), validPNGPayload...), make([]byte, 100)...))
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: rBig.ID, OwnerID: "u1"}); !errors.Is(err, ErrSizeExceeded) {
			t.Fatalf("expected ErrSizeExceeded, got %v", err)
		}
		recBig, _ := store.Get(ctx, rBig.ID)
		if recBig.Status != StatusRejected || objs.exists(rBig.StagingKey) {
			t.Fatalf("expected rejected record with deleted staging object, got %+v", recBig)
		}

		// Expected SHA-256 mismatch -> rejected.
		rHash := stageOne("image/png")
		objs.seed(rHash.StagingKey, "image/png", validPNGPayload)
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: rHash.ID, OwnerID: "u1", ExpectedSHA256: sha256Hex(validJPEGPayload)}); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("expected ErrHashMismatch, got %v", err)
		}
		recHash, _ := store.Get(ctx, rHash.ID)
		if recHash.Status != StatusRejected {
			t.Fatalf("expected StatusRejected on hash mismatch, got %s", recHash.Status)
		}

		// Fileguard MIME mismatch (JPEG bytes declared as PNG).
		rMIME := stageOne("image/png")
		objs.seed(rMIME.StagingKey, "image/png", validJPEGPayload)
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: rMIME.ID, OwnerID: "u1"}); !errors.Is(err, ErrInvalidMIME) || !errors.Is(err, fileguard.ErrMIMEMismatch) {
			t.Fatalf("expected ErrInvalidMIME wrapping fileguard.ErrMIMEMismatch, got %v", err)
		}

		// Fileguard active-content / SVG masquerade rejection.
		rSVG := stageOne("image/png")
		objs.seed(rSVG.StagingKey, "image/png", []byte(`<svg onload="alert(1)"></svg>`))
		if _, err := p.Complete(ctx, CompleteRequest{UploadID: rSVG.ID, OwnerID: "u1"}); !errors.Is(err, fileguard.ErrUnsafeContent) {
			t.Fatalf("expected fileguard.ErrUnsafeContent, got %v", err)
		}
	})

	t.Run("Stripper errors, oversize stripped output, Put error, Promote error, Transition failure & panic cleanup", func(t *testing.T) {
		// Stripper error rejects and deletes staging object.
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		pStripErr := newTestPipeline(store, objs, func(_ []byte, _ string) ([]byte, error) {
			return nil, errors.New("corrupt exif")
		})
		r1, _ := pStripErr.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 32})
		objs.seed(r1.Record.StagingKey, "image/png", validPNGPayload)
		if _, err := pStripErr.Complete(ctx, CompleteRequest{UploadID: r1.Record.ID, OwnerID: "u1"}); err == nil {
			t.Fatal("expected stripper error")
		}
		if rec, _ := store.Get(ctx, r1.Record.ID); rec.Status != StatusRejected || objs.exists(r1.Record.StagingKey) {
			t.Fatalf("expected rejected record & deleted staging on stripper failure, got %+v", rec)
		}

		// Stripper returns oversized output -> fileguard.ErrPayloadTooLarge mapped to ErrSizeExceeded & rejected.
		pStripBig := newTestPipeline(store, objs, func(_ []byte, _ string) ([]byte, error) {
			return append(append([]byte(nil), validPNGPayload...), make([]byte, 80)...), nil
		})
		rBigStrip, _ := pStripBig.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 32})
		objs.seed(rBigStrip.Record.StagingKey, "image/png", validPNGPayload)
		if _, err := pStripBig.Complete(ctx, CompleteRequest{UploadID: rBigStrip.Record.ID, OwnerID: "u1"}); !errors.Is(err, ErrSizeExceeded) || !errors.Is(err, fileguard.ErrPayloadTooLarge) {
			t.Fatalf("expected ErrSizeExceeded wrapping fileguard.ErrPayloadTooLarge, got %v", err)
		}
		if rec, _ := store.Get(ctx, rBigStrip.Record.ID); rec.Status != StatusRejected || objs.exists(rBigStrip.Record.StagingKey) {
			t.Fatalf("expected rejected record & deleted staging on post-strip failure, got %+v", rec)
		}

		// Stripper Put error.
		pStripPut := newTestPipeline(store, objs, func(data []byte, _ string) ([]byte, error) { return data, nil })
		rPutErr, _ := pStripPut.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 32})
		objs.seed(rPutErr.Record.StagingKey, "image/png", validPNGPayload)
		objs.putErr = errors.New("put failed")
		if _, err := pStripPut.Complete(ctx, CompleteRequest{UploadID: rPutErr.Record.ID, OwnerID: "u1"}); err == nil {
			t.Fatal("expected Put error")
		}
		objs.putErr = nil

		// Promote TOCTOU checksum mismatch -> rejects and deletes tampered staging object.
		pPromErr := newTestPipeline(store, objs, nil)
		objs.promoteErr = ErrHashMismatch
		if _, err := pPromErr.Complete(ctx, CompleteRequest{UploadID: rPutErr.Record.ID, OwnerID: "u1"}); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("expected ErrHashMismatch from Promote, got %v", err)
		}
		if rec, _ := store.Get(ctx, rPutErr.Record.ID); rec.Status != StatusRejected || objs.exists(rPutErr.Record.StagingKey) {
			t.Fatalf("expected rejected record & deleted staging on Promote ErrHashMismatch, got %+v", rec)
		}
		objs.promoteErr = nil

		// Transition failure cleans up promoted object (both clean delete and delete error join).
		fStore := &faultStore{Store: NewMemoryStore(), transitionErr: errors.New("db write failed")}
		objs2 := newFakeObjectStore(true)
		pTrans := newTestPipeline(fStore, objs2, nil)
		r2, _ := pTrans.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 32})
		objs2.seed(r2.Record.StagingKey, "image/png", validPNGPayload)
		if _, err := pTrans.Complete(ctx, CompleteRequest{UploadID: r2.Record.ID, OwnerID: "u1"}); err == nil {
			t.Fatal("expected transition error")
		}
		finalKey := buildScopedKey(DefaultFinalPrefix, "", r2.Record.ID, ".png")
		if objs2.exists(finalKey) {
			t.Fatal("expected promoted object to be cleaned up on transition failure")
		}

		// Transition failure where cleanup delete also fails.
		objs2.seed(r2.Record.StagingKey, "image/png", validPNGPayload)
		objs2.deleteErrByKey[finalKey] = errors.New("cleanup delete failed")
		if _, err := pTrans.Complete(ctx, CompleteRequest{UploadID: r2.Record.ID, OwnerID: "u1"}); err == nil || !errors.Is(err, objs2.deleteErrByKey[finalKey]) {
			t.Fatalf("expected joined transition + cleanup error, got %v", err)
		}
		delete(objs2.deleteErrByKey, finalKey)

		// Panic inside Store.Transition still cleans up promoted object via defer guard.
		panicStore := &faultStore{
			Store: NewMemoryStore(),
			onTransition: func(string, Status, Status) error {
				panic("simulated store panic")
			},
		}
		objs3 := newFakeObjectStore(true)
		pPanic := newTestPipeline(panicStore, objs3, nil)
		rPanic, _ := pPanic.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "a.png", DeclaredMIME: "image/png", SizeBytes: 32})
		objs3.seed(rPanic.Record.StagingKey, "image/png", validPNGPayload)
		panicked := false
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			_, _ = pPanic.Complete(ctx, CompleteRequest{UploadID: rPanic.Record.ID, OwnerID: "u1"})
		}()
		panicFinalKey := buildScopedKey(DefaultFinalPrefix, "", rPanic.Record.ID, ".png")
		if !panicked || objs3.exists(panicFinalKey) {
			t.Fatalf("expected panic propagation + finalKey cleanup (panicked=%v exists=%v)", panicked, objs3.exists(panicFinalKey))
		}
	})

	t.Run("Concurrent Complete calls are race-free with single winner and intact live object", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		objs.promoteKeepSrc = true
		p := newTestPipeline(store, objs, nil)

		staged, err := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "race.png", DeclaredMIME: "image/png", SizeBytes: int64(len(validPNGPayload))})
		if err != nil {
			t.Fatalf("Stage: %v", err)
		}
		objs.seed(staged.Record.StagingKey, "image/png", validPNGPayload)

		var wins atomic.Int32
		var wg sync.WaitGroup
		for range 12 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := p.Complete(ctx, CompleteRequest{UploadID: staged.Record.ID, OwnerID: "u1"}); err == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("expected exactly 1 winning Complete call, got %d", wins.Load())
		}
		finalRec, err := store.Get(ctx, staged.Record.ID)
		if err != nil || finalRec.Status != StatusClean {
			t.Fatalf("expected final StatusClean record, got (%+v, %v)", finalRec, err)
		}
		if !objs.exists(finalRec.FinalKey) {
			t.Fatalf("expected winner's live committed object %q to survive losing CAS goroutines", finalRec.FinalKey)
		}
		_ = fmt.Sprint(finalRec.ID)

		// Deterministic CAS-loser test: Transition returns ErrInvalidState while winner already committed FinalKey.
		detStore := NewMemoryStore()
		detObjs := newFakeObjectStore(true)
		detObjs.promoteKeepSrc = true
		raceStore := &faultStore{Store: detStore}
		pDet := newTestPipeline(raceStore, detObjs, nil)
		detStaged, err := pDet.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "det.png", DeclaredMIME: "image/png", SizeBytes: int64(len(validPNGPayload))})
		if err != nil {
			t.Fatalf("Stage: %v", err)
		}
		detObjs.seed(detStaged.Record.StagingKey, "image/png", validPNGPayload)
		detFinalKey := buildScopedKey(DefaultFinalPrefix, "", detStaged.Record.ID, ".png")
		raceStore.onTransition = func(id string, from, to Status) error {
			// Simulate concurrent winner committing StatusClean with the exact same finalKey before loser's CAS runs.
			_, _ = detStore.Transition(ctx, id, StatusPending, StatusClean, TransitionPatch{
				FinalKey: detFinalKey,
				SHA256:   sha256Hex(validPNGPayload),
			})
			return ErrInvalidState
		}
		if _, err := pDet.Complete(ctx, CompleteRequest{UploadID: detStaged.Record.ID, OwnerID: "u1"}); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for deterministic CAS loser, got %v", err)
		}
		if !detObjs.exists(detFinalKey) {
			t.Fatalf("expected CAS loser NOT to delete winner's committed object %q", detFinalKey)
		}
	})
}
