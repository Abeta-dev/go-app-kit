// SPDX-License-Identifier: MIT

package upload

import (
	"context"
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewScanWorkerValidation(t *testing.T) {
	store := NewMemoryStore()
	objs := newFakeObjectStore(true)
	scanner := AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
		return AVVerdict{Clean: true}, nil
	})

	cases := []struct {
		name string
		cfg  ScanWorkerConfig
	}{
		{name: "nil store", cfg: ScanWorkerConfig{Objects: objs, Scanner: scanner}},
		{name: "nil objects", cfg: ScanWorkerConfig{Store: store, Scanner: scanner}},
		{name: "nil scanner", cfg: ScanWorkerConfig{Store: store, Objects: objs}},
		{name: "negative max scan bytes", cfg: ScanWorkerConfig{Store: store, Objects: objs, Scanner: scanner, MaxScanBytes: -1}},
		{name: "maxint64 max scan bytes", cfg: ScanWorkerConfig{Store: store, Objects: objs, Scanner: scanner, MaxScanBytes: math.MaxInt64}},
		{name: "invalid quarantine prefix", cfg: ScanWorkerConfig{Store: store, Objects: objs, Scanner: scanner, QuarantinePrefix: "../bad"}},
		{name: "public quarantine prefix", cfg: ScanWorkerConfig{Store: store, Objects: objs, Scanner: scanner, QuarantinePrefix: "public/quarantine"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewScanWorker(tc.cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig, got %v", err)
			}
		})
	}
}

func TestScanWorkerProcessScan(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	now := time.Date(2026, 7, 1, 14, 0, 0, 0, time.UTC)

	seedScanning := func(store Store, objs *fakeObjectStore, id string, payload []byte) Record {
		finalKey := "private/uploads/" + id + ".pdf"
		objs.seed(finalKey, "application/pdf", payload)
		rec := Record{
			ID:           id,
			OwnerID:      "u1",
			TenantID:     "t1",
			StagingKey:   "private/staging/" + id + ".pdf",
			FinalKey:     finalKey,
			DeclaredMIME: "application/pdf",
			DetectedMIME: "application/pdf",
			Filename:     "file.pdf",
			SizeBytes:    int64(len(payload)),
			SHA256:       sha256Hex(payload),
			Status:       StatusScanning,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := store.Create(ctx, rec); err != nil {
			t.Fatalf("Create: %v", err)
		}
		return rec
	}

	t.Run("Clean verdict transitions to StatusClean and fires OnVerdict", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		rec := seedScanning(store, objs, "clean-1", validPDFPayload)

		var hooked Record
		w, err := NewScanWorker(ScanWorkerConfig{
			Store:        store,
			Objects:      objs,
			MaxScanBytes: int64(len(validPDFPayload)), // exact boundary
			Scanner: AVScannerFunc(func(_ context.Context, r io.Reader) (AVVerdict, error) {
				b, rerr := io.ReadAll(r)
				if rerr != nil || len(b) != len(validPDFPayload) {
					return AVVerdict{}, rerr
				}
				return AVVerdict{Clean: true}, nil
			}),
			OnVerdict: func(_ context.Context, r Record) { hooked = r },
		})
		if err != nil {
			t.Fatalf("NewScanWorker: %v", err)
		}

		updated, err := w.ProcessScan(ctx, rec.ID)
		if err != nil || updated.Status != StatusClean || hooked.Status != StatusClean {
			t.Fatalf("expected StatusClean + OnVerdict, got (%+v, %v, hooked=%+v)", updated, err, hooked)
		}

		// TOCTOU hash mismatch on clean verdict must fail closed without marking StatusClean.
		recTampered := seedScanning(store, objs, "tampered-1", validPDFPayload)
		objs.seed(recTampered.FinalKey, "application/pdf", append(append([]byte(nil), validPDFPayload...), 'X'))
		wTamper, _ := NewScanWorker(ScanWorkerConfig{
			Store:   store,
			Objects: objs,
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
				// Deliberately stop early without reading stream: tail drain + SHA-256 check must catch tampering!
				return AVVerdict{Clean: true}, nil
			}),
		})
		if _, err := wTamper.ProcessScan(ctx, recTampered.ID); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("expected ErrHashMismatch on tampered promoted object, got %v", err)
		}
		if cur, _ := store.Get(ctx, recTampered.ID); cur.Status != StatusScanning {
			t.Fatalf("expected tampered record to remain StatusScanning, got %s", cur.Status)
		}

		// Partial-reading scanner on oversized stream caught during tail drain.
		recBigStream := seedScanning(store, objs, "big-stream", validPDFPayload)
		// Shrink recorded SizeBytes so pre-check passes, while actual object exceeds MaxScanBytes=4.
		_ = store.Delete(ctx, recBigStream.ID)
		recBigStream.SizeBytes = 4
		_ = store.Create(ctx, recBigStream)
		wPartialBig, _ := NewScanWorker(ScanWorkerConfig{
			Store:        store,
			Objects:      objs,
			MaxScanBytes: 4,
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
				return AVVerdict{Clean: true}, nil
			}),
		})
		if _, err := wPartialBig.ProcessScan(ctx, recBigStream.ID); !errors.Is(err, ErrSizeExceeded) {
			t.Fatalf("expected ErrSizeExceeded on tail drain, got %v", err)
		}

		// Record with empty SHA256 succeeds when clean; malformed SHA256 fails closed.
		recNoHash := seedScanning(store, objs, "no-hash", validPDFPayload)
		_ = store.Delete(ctx, recNoHash.ID)
		recNoHash.SHA256 = ""
		_ = store.Create(ctx, recNoHash)
		if got, err := wTamper.ProcessScan(ctx, recNoHash.ID); err != nil || got.Status != StatusClean {
			t.Fatalf("expected empty-hash clean scan success, got (%+v, %v)", got, err)
		}
		recBadHash := seedScanning(store, objs, "bad-hash", validPDFPayload)
		_ = store.Delete(ctx, recBadHash.ID)
		recBadHash.SHA256 = "not-valid-hex"
		_ = store.Create(ctx, recBadHash)
		if _, err := wTamper.ProcessScan(ctx, recBadHash.ID); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("expected ErrHashMismatch for malformed stored hash, got %v", err)
		}
	})

	t.Run("Infected verdict deletes object and marks StatusQuarantined", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		rec := seedScanning(store, objs, "inf-1", validPDFPayload)

		var hooked Record
		w, _ := NewScanWorker(ScanWorkerConfig{
			Store:   store,
			Objects: objs,
			Clock:   func() time.Time { return now },
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
				return AVVerdict{Clean: false, Signature: "Eicar-Signature"}, ErrMalwareDetected
			}),
			OnVerdict: func(_ context.Context, r Record) { hooked = r },
		})

		updated, err := w.ProcessScan(ctx, rec.ID)
		if !errors.Is(err, ErrMalwareDetected) {
			t.Fatalf("expected ErrMalwareDetected, got %v", err)
		}
		if updated.Status != StatusQuarantined || updated.QuarantineReason != "Eicar-Signature" || hooked.ID != rec.ID {
			t.Fatalf("unexpected quarantined record: %+v", updated)
		}
		if objs.exists(rec.FinalKey) {
			t.Fatal("expected infected object to be deleted")
		}
	})

	t.Run("Infected verdict with empty signature and delete error still marks StatusQuarantined", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		rec := seedScanning(store, objs, "inf-2", validPDFPayload)
		delErr := errors.New("storage timeout")
		objs.deleteErrByKey[rec.FinalKey] = delErr

		w, _ := NewScanWorker(ScanWorkerConfig{
			Store:   store,
			Objects: objs,
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
				return AVVerdict{Clean: false, Signature: ""}, nil
			}),
		})

		updated, err := w.ProcessScan(ctx, rec.ID)
		if !errors.Is(err, ErrMalwareDetected) || !errors.Is(err, delErr) {
			t.Fatalf("expected joined ErrMalwareDetected + delErr, got %v", err)
		}
		if updated.Status != StatusQuarantined || updated.QuarantineReason != "malware detected" {
			t.Fatalf("unexpected record: %+v", updated)
		}
	})

	t.Run("Forensic QuarantinePrefix relocates infected object with private, no-store and cleans up failures", func(t *testing.T) {
		store := NewMemoryStore()
		capObjs := &capableObjectStore{fakeObjectStore: newFakeObjectStore(true)}
		capObjs.promoteKeepSrc = true
		rec := seedScanning(store, capObjs.fakeObjectStore, "inf-forensic", validPDFPayload)

		var hooked Record
		w, err := NewScanWorker(ScanWorkerConfig{
			Store:            store,
			Objects:          capObjs,
			QuarantinePrefix: "private/quarantine/",
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
				return AVVerdict{Clean: false, Signature: "Trojan.PDF"}, ErrMalwareDetected
			}),
			OnVerdict: func(_ context.Context, r Record) { hooked = r },
		})
		if err != nil {
			t.Fatalf("NewScanWorker: %v", err)
		}

		updated, err := w.ProcessScan(ctx, rec.ID)
		if !errors.Is(err, ErrMalwareDetected) {
			t.Fatalf("expected ErrMalwareDetected, got %v", err)
		}
		wantKey := "private/quarantine/t1/inf-forensic.pdf"
		if updated.Status != StatusQuarantined || updated.FinalKey != wantKey || hooked.FinalKey != wantKey {
			t.Fatalf("unexpected forensic quarantine record: %+v", updated)
		}
		if capObjs.lastCacheControl != QuarantineCacheControl {
			t.Fatalf("expected quarantine Cache-Control %q, got %q", QuarantineCacheControl, capObjs.lastCacheControl)
		}
		if capObjs.exists(rec.FinalKey) || !capObjs.exists(wantKey) {
			t.Fatalf("expected object moved to quarantine (old=%v new=%v)", capObjs.exists(rec.FinalKey), capObjs.exists(wantKey))
		}

		// Fallback to Promote when PromoteWithCacheControl returns ErrUnsupportedOperation,
		// and join source delete failure onto ErrMalwareDetected.
		rec2 := seedScanning(store, capObjs.fakeObjectStore, "inf-fallback", validPDFPayload)
		capObjs.ccPromoteErr = ErrUnsupportedOperation
		srcDelErr := errors.New("source delete failed")
		capObjs.deleteErrByKey[rec2.FinalKey] = srcDelErr
		if _, err := w.ProcessScan(ctx, rec2.ID); !errors.Is(err, ErrMalwareDetected) || !errors.Is(err, srcDelErr) {
			t.Fatalf("expected joined ErrMalwareDetected + srcDelErr, got %v", err)
		}
		capObjs.ccPromoteErr = nil
		delete(capObjs.deleteErrByKey, rec2.FinalKey)

		// Relocation Promote failure & Transition failure paths clean up orphaned quarantineKey.
		rec3 := seedScanning(store, capObjs.fakeObjectStore, "inf-prom-err", validPDFPayload)
		capObjs.ccPromoteErr = errors.New("copy failed")
		if _, err := w.ProcessScan(ctx, rec3.ID); err == nil {
			t.Fatal("expected promote error")
		}
		capObjs.ccPromoteErr = nil

		fStore := &faultStore{Store: store, transitionErr: errors.New("db fail")}
		wFailTrans, _ := NewScanWorker(ScanWorkerConfig{
			Store:            fStore,
			Objects:          capObjs.fakeObjectStore,
			QuarantinePrefix: "private/quarantine",
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
				return AVVerdict{Clean: false, Signature: "Mal"}, ErrMalwareDetected
			}),
		})
		qKey3 := "private/quarantine/t1/inf-prom-err.pdf"
		if _, err := wFailTrans.ProcessScan(ctx, rec3.ID); err == nil {
			t.Fatal("expected transition error in forensic quarantine")
		}
		if capObjs.exists(qKey3) {
			t.Fatal("expected orphaned quarantineKey to be cleaned up on Transition failure")
		}

		// Transition failure where quarantineKey cleanup delete also fails joins both errors.
		capObjs.seed(rec3.FinalKey, "application/pdf", validPDFPayload)
		qCleanupErr := errors.New("quarantine cleanup failed")
		capObjs.deleteErrByKey[qKey3] = qCleanupErr
		if _, err := wFailTrans.ProcessScan(ctx, rec3.ID); err == nil || !errors.Is(err, qCleanupErr) {
			t.Fatalf("expected joined transition + cleanup error, got %v", err)
		}
		delete(capObjs.deleteErrByKey, qKey3)

		// Panic during Transition in relocateToQuarantine cleans up quarantineKey via defer.
		recPanic := seedScanning(store, capObjs.fakeObjectStore, "inf-panic", validPDFPayload)
		panicStore := &faultStore{
			Store: store,
			onTransition: func(string, Status, Status) error {
				panic("simulated quarantine transition panic")
			},
		}
		wPanic, _ := NewScanWorker(ScanWorkerConfig{
			Store:            panicStore,
			Objects:          capObjs.fakeObjectStore,
			QuarantinePrefix: "private/quarantine",
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
				return AVVerdict{Clean: false, Signature: "Mal"}, ErrMalwareDetected
			}),
		})
		panicked := false
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			_, _ = wPanic.ProcessScan(ctx, recPanic.ID)
		}()
		qKeyPanic := "private/quarantine/t1/inf-panic.pdf"
		if !panicked || capObjs.exists(qKeyPanic) {
			t.Fatalf("expected panic propagation + quarantineKey cleanup (panicked=%v exists=%v)", panicked, capObjs.exists(qKeyPanic))
		}

		// Unsafe record ID / TenantID rejected before quarantine key construction.
		badIDRec := Record{ID: "../bad", FinalKey: "private/uploads/bad.pdf", Status: StatusScanning}
		_ = store.Create(ctx, badIDRec)
		capObjs.seed(badIDRec.FinalKey, "application/pdf", validPDFPayload)
		if _, err := w.ProcessScan(ctx, badIDRec.ID); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for unsafe record ID in quarantine, got %v", err)
		}
		badTenantRec := Record{ID: "bad-t", TenantID: "t/escape", FinalKey: "private/uploads/bad-t.pdf", Status: StatusScanning}
		_ = store.Create(ctx, badTenantRec)
		capObjs.seed(badTenantRec.FinalKey, "application/pdf", validPDFPayload)
		if _, err := w.ProcessScan(ctx, badTenantRec.ID); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for unsafe TenantID in quarantine, got %v", err)
		}
	})

	t.Run("Oversized payload, scanner unavailable, canceled context, and guard errors", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		rec := seedScanning(store, objs, "scan-edge", validPDFPayload)

		// Record size pre-check & strictLimitReader oversize check -> stays StatusScanning with ErrSizeExceeded.
		wTiny, _ := NewScanWorker(ScanWorkerConfig{
			Store:        store,
			Objects:      objs,
			MaxScanBytes: 4,
			Scanner: AVScannerFunc(func(_ context.Context, r io.Reader) (AVVerdict, error) {
				_, rerr := io.ReadAll(r)
				return AVVerdict{}, rerr
			}),
		})
		if _, err := wTiny.ProcessScan(ctx, rec.ID); !errors.Is(err, ErrSizeExceeded) {
			t.Fatalf("expected ErrSizeExceeded from rec.SizeBytes pre-check, got %v", err)
		}
		// Lower rec.SizeBytes to exercise streaming strictLimitReader path as well.
		recStream := seedScanning(store, objs, "scan-stream-big", validPDFPayload)
		_ = store.Delete(ctx, recStream.ID)
		recStream.SizeBytes = 2
		_ = store.Create(ctx, recStream)
		if _, err := wTiny.ProcessScan(ctx, recStream.ID); !errors.Is(err, ErrSizeExceeded) {
			t.Fatalf("expected ErrSizeExceeded from strictLimitReader, got %v", err)
		}
		got, _ := store.Get(ctx, rec.ID)
		if got.Status != StatusScanning {
			t.Fatalf("expected fail-closed StatusScanning, got %s", got.Status)
		}

		// ObjectStatter pre-check error & oversize before Get.
		capObjs := &capableObjectStore{fakeObjectStore: objs}
		wCap, _ := NewScanWorker(ScanWorkerConfig{
			Store:            store,
			Objects:          capObjs,
			MaxScanBytes:     64,
			QuarantinePrefix: "private/quarantine",
			Scanner:          AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) { return AVVerdict{Clean: true}, nil }),
		})
		capObjs.statErr = errors.New("stat timeout")
		if _, err := wCap.ProcessScan(ctx, rec.ID); err == nil {
			t.Fatal("expected StatSize error")
		}
		capObjs.statErr = nil
		capObjs.statOverrideSize = 999
		if _, err := wCap.ProcessScan(ctx, rec.ID); !errors.Is(err, ErrSizeExceeded) {
			t.Fatalf("expected StatSize ErrSizeExceeded, got %v", err)
		}
		capObjs.statOverrideSize = 0

		// Invalid FinalKey & already-under-quarantine FinalKey checks.
		_ = store.Create(ctx, Record{ID: "bad-fk", Status: StatusScanning, FinalKey: "../escape.pdf"})
		if _, err := wCap.ProcessScan(ctx, "bad-fk"); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for invalid FinalKey, got %v", err)
		}
		_ = store.Create(ctx, Record{ID: "already-q", Status: StatusScanning, FinalKey: "private/quarantine/t1/already-q.pdf"})
		if _, err := wCap.ProcessScan(ctx, "already-q"); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for FinalKey under quarantine prefix, got %v", err)
		}

		// Generic scanner error wrapped with ErrScannerUnavailable.
		wUnavail, _ := NewScanWorker(ScanWorkerConfig{
			Store:   store,
			Objects: objs,
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
				return AVVerdict{}, errors.New("clamd connection refused")
			}),
		})
		if _, err := wUnavail.ProcessScan(ctx, rec.ID); !errors.Is(err, ErrScannerUnavailable) {
			t.Fatalf("expected ErrScannerUnavailable, got %v", err)
		}

		// Already-wrapped ErrScannerUnavailable passed through cleanly.
		wDirectUnavail, _ := NewScanWorker(ScanWorkerConfig{
			Store:   store,
			Objects: objs,
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
				return AVVerdict{}, ErrScannerUnavailable
			}),
		})
		if _, err := wDirectUnavail.ProcessScan(ctx, rec.ID); !errors.Is(err, ErrScannerUnavailable) {
			t.Fatalf("expected ErrScannerUnavailable, got %v", err)
		}

		// Context cancellation during Scan returns ctx.Err().
		scanCtx, scanCancel := context.WithCancel(ctx)
		wCancel, _ := NewScanWorker(ScanWorkerConfig{
			Store:   store,
			Objects: objs,
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) {
				scanCancel()
				return AVVerdict{}, errors.New("socket closed")
			}),
		})
		if _, err := wCancel.ProcessScan(scanCtx, rec.ID); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}

		// Pre-canceled ctx, empty id, missing record, wrong state, object get error, transition errors.
		if _, err := wUnavail.ProcessScan(canceledCtx, rec.ID); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if _, err := wUnavail.ProcessScan(ctx, "  "); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig, got %v", err)
		}
		if _, err := wUnavail.ProcessScan(ctx, "missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}

		objs.getErr = errors.New("s3 timeout")
		if _, err := wUnavail.ProcessScan(ctx, rec.ID); err == nil {
			t.Fatal("expected object get error")
		}
		objs.getErr = nil

		// Clean and infected transition error paths.
		fStore := &faultStore{Store: store, transitionErr: errors.New("db fail")}
		wCleanFail, _ := NewScanWorker(ScanWorkerConfig{
			Store: fStore, Objects: objs,
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) { return AVVerdict{Clean: true}, nil }),
		})
		if _, err := wCleanFail.ProcessScan(ctx, rec.ID); err == nil {
			t.Fatal("expected transition error on clean")
		}
		wInfFail, _ := NewScanWorker(ScanWorkerConfig{
			Store: fStore, Objects: objs,
			Scanner: AVScannerFunc(func(_ context.Context, _ io.Reader) (AVVerdict, error) { return AVVerdict{Clean: false}, nil }),
		})
		if _, err := wInfFail.ProcessScan(ctx, rec.ID); err == nil {
			t.Fatal("expected transition error on infected")
		}

		// Non-scanning record rejected with ErrInvalidState.
		_, _ = store.Transition(ctx, rec.ID, StatusScanning, StatusClean, TransitionPatch{UpdatedAt: now})
		if _, err := wUnavail.ProcessScan(ctx, rec.ID); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("expected ErrInvalidState for StatusClean record, got %v", err)
		}
	})

	t.Run("Concurrent ProcessScan calls are race-free with single winner", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		rec := seedScanning(store, objs, "race-scan", validPDFPayload)
		w, _ := NewScanWorker(ScanWorkerConfig{
			Store:   store,
			Objects: objs,
			Scanner: AVScannerFunc(func(_ context.Context, r io.Reader) (AVVerdict, error) {
				_, _ = io.ReadAll(r)
				return AVVerdict{Clean: true}, nil
			}),
		})
		var wins atomic.Int32
		var wg sync.WaitGroup
		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := w.ProcessScan(ctx, rec.ID); err == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("expected 1 winning scan transition, got %d", wins.Load())
		}
	})
}

func TestGCWorkerLegalHoldFailClosedAndSweeps(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	now := time.Date(2026, 7, 1, 16, 0, 0, 0, time.UTC)

	t.Run("NewGCWorker validation", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		if _, err := NewGCWorker(GCWorkerConfig{Objects: objs}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for nil store, got %v", err)
		}
		if _, err := NewGCWorker(GCWorkerConfig{Store: store}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for nil objects, got %v", err)
		}
		if _, err := NewGCWorker(GCWorkerConfig{Store: store, Objects: objs, BatchSize: -1}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for negative batch size, got %v", err)
		}
		if _, err := NewGCWorker(GCWorkerConfig{Store: store, Objects: objs, OrphanGrace: -time.Second}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for negative orphan grace, got %v", err)
		}
	})

	t.Run("RunOnce sweeps expired pending and orphans while respecting fail-closed legal hold", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)

		records := []Record{
			{ID: "exp-ok", Status: StatusPending, StagingKey: "private/staging/exp-ok.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)},
			{ID: "exp-held", Status: StatusPending, StagingKey: "private/staging/exp-held.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)},
			{ID: "exp-err", Status: StatusPending, StagingKey: "private/staging/exp-err.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)},
			{ID: "orph-del", Status: StatusDeleted, StagingKey: "private/staging/orph-del.png", FinalKey: "private/uploads/orph-del.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Minute)},
			{ID: "orph-clean-exp", Status: StatusClean, StagingKey: "", FinalKey: "private/uploads/orph-clean-exp.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(-time.Second)},
			{ID: "orph-held", Status: StatusQuarantined, FinalKey: "private/quarantine/orph-held.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Minute)},
			{ID: "live-pending", Status: StatusPending, StagingKey: "private/staging/live-pending.png", CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour)},
		}
		for _, r := range records {
			_ = store.Create(ctx, r)
			if r.StagingKey != "" {
				objs.seed(r.StagingKey, "image/png", validPNGPayload)
			}
			if r.FinalKey != "" {
				objs.seed(r.FinalKey, "image/png", validPNGPayload)
			}
		}

		holdCheckerErr := errors.New("hold service unavailable")
		gc, err := NewGCWorker(GCWorkerConfig{
			Store:   store,
			Objects: objs,
			Clock:   func() time.Time { return now },
			LegalHold: LegalHoldCheckerFunc(func(_ context.Context, rec Record) (bool, error) {
				switch rec.ID {
				case "exp-held", "orph-held":
					return true, nil
				case "exp-err":
					return false, holdCheckerErr
				default:
					return false, nil
				}
			}),
		})
		if err != nil {
			t.Fatalf("NewGCWorker: %v", err)
		}

		rep, runErr := gc.RunOnce(ctx)
		if !errors.Is(runErr, ErrLegalHoldActive) || !errors.Is(runErr, holdCheckerErr) {
			t.Fatalf("expected fail-closed legal-hold error, got %v", runErr)
		}
		if rep.ExpiredDeleted != 1 || rep.OrphansDeleted != 2 || rep.SkippedLegalHold != 3 || rep.Errors != 1 {
			t.Fatalf("unexpected GCReport: %+v", rep)
		}

		// Verify deleted objects and records are gone, held/error/live ones untouched!
		if objs.exists("private/staging/exp-ok.png") || objs.exists("private/uploads/orph-del.png") || objs.exists("private/uploads/orph-clean-exp.png") {
			t.Fatal("expected swept objects to be deleted")
		}
		for _, keepID := range []string{"exp-held", "exp-err", "orph-held", "live-pending"} {
			if _, err := store.Get(ctx, keepID); err != nil {
				t.Fatalf("expected %s to be preserved, got %v", keepID, err)
			}
		}
		if !objs.exists("private/staging/exp-held.png") || !objs.exists("private/staging/exp-err.png") || !objs.exists("private/quarantine/orph-held.png") {
			t.Fatal("expected held and checker-error objects to remain untouched (fail-closed)")
		}
	})

	t.Run("Delete enforces legal hold fail-closed and deletes unheld records", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		_ = store.Create(ctx, Record{ID: "del-1", Status: StatusClean, FinalKey: "private/uploads/del-1.png", CreatedAt: now, UpdatedAt: now})
		_ = store.Create(ctx, Record{ID: "del-held", Status: StatusClean, FinalKey: "private/uploads/del-held.png", CreatedAt: now, UpdatedAt: now})
		_ = store.Create(ctx, Record{ID: "del-err", Status: StatusClean, FinalKey: "private/uploads/del-err.png", CreatedAt: now, UpdatedAt: now})
		objs.seed("private/uploads/del-1.png", "image/png", validPNGPayload)
		objs.seed("private/uploads/del-held.png", "image/png", validPNGPayload)
		objs.seed("private/uploads/del-err.png", "image/png", validPNGPayload)

		gc, _ := NewGCWorker(GCWorkerConfig{
			Store:   store,
			Objects: objs,
			LegalHold: LegalHoldCheckerFunc(func(_ context.Context, rec Record) (bool, error) {
				if rec.ID == "del-held" {
					return true, nil
				}
				if rec.ID == "del-err" {
					return false, errors.New("policy db down")
				}
				return false, nil
			}),
		})

		if err := gc.Delete(canceledCtx, "del-1"); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if err := gc.Delete(ctx, " "); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig, got %v", err)
		}
		if err := gc.Delete(ctx, "missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}
		if err := gc.Delete(ctx, "del-held"); !errors.Is(err, ErrLegalHoldActive) {
			t.Fatalf("expected ErrLegalHoldActive, got %v", err)
		}
		if err := gc.Delete(ctx, "del-err"); !errors.Is(err, ErrLegalHoldActive) {
			t.Fatalf("expected fail-closed ErrLegalHoldActive on checker err, got %v", err)
		}
		if err := gc.Delete(ctx, "del-1"); err != nil {
			t.Fatalf("Delete unheld failed: %v", err)
		}
		if objs.exists("private/uploads/del-1.png") {
			t.Fatal("expected deleted object gone")
		}
		if !objs.exists("private/uploads/del-held.png") || !objs.exists("private/uploads/del-err.png") {
			t.Fatal("expected held objects preserved")
		}
	})

	t.Run("RunOnce error paths, deduplication, race skip, and ctx cancel", func(t *testing.T) {
		baseStore := NewMemoryStore()
		fStore := &faultStore{Store: baseStore}
		objs := newFakeObjectStore(true)
		gc, _ := NewGCWorker(GCWorkerConfig{Store: fStore, Objects: objs, Clock: func() time.Time { return now }})

		if _, err := gc.RunOnce(canceledCtx); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}

		// ListExpired error.
		fStore.listExpiredErr = errors.New("list expired boom")
		if rep, err := gc.RunOnce(ctx); err == nil || rep.Errors != 1 {
			t.Fatalf("expected ListExpired error, got (%+v, %v)", rep, err)
		}
		fStore.listExpiredErr = nil

		// ListOrphaned error.
		fStore.listOrphanedErr = errors.New("list orphan boom")
		if rep, err := gc.RunOnce(ctx); err == nil || rep.Errors != 1 {
			t.Fatalf("expected ListOrphaned error, got (%+v, %v)", rep, err)
		}
		fStore.listOrphanedErr = nil

		// Deduplication between expired and orphaned + ErrInvalidState race skip.
		dupRec := Record{ID: "dup-1", Status: StatusPending, StagingKey: "private/staging/dup-1.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)}
		raceRec := Record{ID: "race-1", Status: StatusPending, StagingKey: "private/staging/race-1.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)}
		_ = baseStore.Create(ctx, dupRec)
		_ = baseStore.Create(ctx, raceRec)
		fStore.customOrphans = []Record{dupRec}
		fStore.onTransition = func(id string, _, _ Status) error {
			if id == "race-1" {
				return ErrInvalidState
			}
			return nil
		}
		rep, err := gc.RunOnce(ctx)
		if err != nil || rep.ExpiredDeleted != 1 || rep.OrphansDeleted != 0 {
			t.Fatalf("expected dedup + race skip, got (%+v, %v)", rep, err)
		}
		fStore.customOrphans = nil
		fStore.onTransition = nil
		_ = baseStore.Delete(ctx, raceRec.ID)

		// Storage staging delete error, final delete error, store delete error, transition error.
		errRec := Record{ID: "err-keys", Status: StatusRejected, StagingKey: "private/staging/ek.png", FinalKey: "private/uploads/ek.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Minute)}
		_ = baseStore.Create(ctx, errRec)
		objs.seed(errRec.StagingKey, "image/png", validPNGPayload)
		objs.seed(errRec.FinalKey, "image/png", validPNGPayload)

		// Transition non-state error.
		fStore.transitionErr = errors.New("db transition down")
		if rep, err := gc.RunOnce(ctx); err == nil || rep.Errors != 1 {
			t.Fatalf("expected transition error, got (%+v, %v)", rep, err)
		}
		fStore.transitionErr = nil

		// Staging delete failure still deletes FinalKey and leaves record in StatusDeleted for retry.
		objs.deleteErrByKey[errRec.StagingKey] = errors.New("staging del err")
		if rep, err := gc.RunOnce(ctx); err == nil || rep.Errors != 1 {
			t.Fatalf("expected staging delete error, got (%+v, %v)", rep, err)
		}
		if objs.exists(errRec.FinalKey) {
			t.Fatal("expected FinalKey to be deleted even when StagingKey delete failed")
		}
		delete(objs.deleteErrByKey, errRec.StagingKey)
		objs.seed(errRec.FinalKey, "image/png", validPNGPayload)

		// FinalKey delete failure.
		objs.deleteErrByKey[errRec.FinalKey] = errors.New("final del err")
		if rep, err := gc.RunOnce(ctx); err == nil || rep.Errors != 1 {
			t.Fatalf("expected final delete error, got (%+v, %v)", rep, err)
		}
		delete(objs.deleteErrByKey, errRec.FinalKey)

		// Store.Delete non-ErrNotFound error.
		fStore.deleteErr = errors.New("store del err")
		if rep, err := gc.RunOnce(ctx); err == nil || rep.Errors != 1 {
			t.Fatalf("expected store delete error, got (%+v, %v)", rep, err)
		}
		fStore.deleteErr = nil

		// Succeeds cleanly once errors clear.
		if rep, err := gc.RunOnce(ctx); err != nil || rep.OrphansDeleted != 1 {
			t.Fatalf("expected retry sweep success, got (%+v, %v)", rep, err)
		}

		// Mid-batch context cancellation in expired sweep (c1 held cancels ctx -> c2 aborts cleanly).
		_ = baseStore.Create(ctx, Record{ID: "c1", Status: StatusPending, StagingKey: "private/staging/c1.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)})
		_ = baseStore.Create(ctx, Record{ID: "c2", Status: StatusPending, StagingKey: "private/staging/c2.png", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)})
		midCtx, midCancel := context.WithCancel(ctx)
		gcCancel, _ := NewGCWorker(GCWorkerConfig{
			Store:   baseStore,
			Objects: objs,
			Clock:   func() time.Time { return now },
			LegalHold: LegalHoldCheckerFunc(func(_ context.Context, _ Record) (bool, error) {
				midCancel()
				return true, nil
			}),
		})
		if _, err := gcCancel.RunOnce(midCtx); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected mid-batch context.Canceled, got %v", err)
		}
	})

	t.Run("Concurrent RunOnce and Complete are race-free", func(t *testing.T) {
		store := NewMemoryStore()
		objs := newFakeObjectStore(true)
		p, _ := NewPipeline(PipelineConfig{
			Store:   store,
			Objects: objs,
			Policy:  Policy{AllowedMIMEs: []string{"image/png"}, StageTTL: time.Minute},
			Clock:   func() time.Time { return now },
		})
		staged, _ := p.Stage(ctx, StageRequest{OwnerID: "u1", Filename: "race.png", DeclaredMIME: "image/png", SizeBytes: int64(len(validPNGPayload))})
		objs.seed(staged.Record.StagingKey, "image/png", validPNGPayload)

		// Advance GC clock past expiry while Complete still runs at `now` to intentionally race!
		gc, _ := NewGCWorker(GCWorkerConfig{
			Store:   store,
			Objects: objs,
			Clock:   func() time.Time { return now.Add(2 * time.Minute) },
		})

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = p.Complete(ctx, CompleteRequest{UploadID: staged.Record.ID, OwnerID: "u1"})
		}()
		go func() {
			defer wg.Done()
			_, _ = gc.RunOnce(ctx)
		}()
		wg.Wait()
	})
}
