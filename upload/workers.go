// SPDX-License-Identifier: MIT

package upload

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

// ScanWorkerConfig configures an asynchronous antivirus ScanWorker.
type ScanWorkerConfig struct {
	Store            Store
	Objects          ObjectStore
	Scanner          AVScanner
	MaxScanBytes     int64
	QuarantinePrefix string
	Clock            Clock
	OnVerdict        ScanVerdictHook
}

// ScanWorker streams promoted objects in StatusScanning through an AVScanner,
// transitioning clean uploads to StatusClean and quarantining or deleting
// infected uploads fail-closed.
type ScanWorker struct {
	store            Store
	objects          ObjectStore
	scanner          AVScanner
	maxScanBytes     int64
	quarantinePrefix string
	clock            Clock
	onVerdict        ScanVerdictHook
}

// NewScanWorker validates cfg and constructs a concurrency-safe ScanWorker.
func NewScanWorker(cfg ScanWorkerConfig) (*ScanWorker, error) {
	if cfg.Store == nil || cfg.Objects == nil || cfg.Scanner == nil {
		return nil, fmt.Errorf("%w: store, object store, and scanner are required", ErrInvalidConfig)
	}
	if cfg.MaxScanBytes < 0 || cfg.MaxScanBytes == math.MaxInt64 {
		return nil, fmt.Errorf("%w: max scan bytes is out of range", ErrInvalidConfig)
	}
	maxScanBytes := cfg.MaxScanBytes
	if maxScanBytes == 0 {
		maxScanBytes = DefaultMaxSizeBytes
	}

	var quarantinePrefix string
	if strings.TrimSpace(cfg.QuarantinePrefix) != "" {
		norm, err := normalizeKeyPrefix(cfg.QuarantinePrefix)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid quarantine prefix", err)
		}
		if isPublicPrefix(norm) {
			return nil, fmt.Errorf("%w: quarantine prefix must not be under public/", ErrInvalidConfig)
		}
		quarantinePrefix = norm
	}

	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	return &ScanWorker{
		store:            cfg.Store,
		objects:          cfg.Objects,
		scanner:          cfg.Scanner,
		maxScanBytes:     maxScanBytes,
		quarantinePrefix: quarantinePrefix,
		clock:            clock,
		onVerdict:        cfg.OnVerdict,
	}, nil
}

// ProcessScan loads uploadID, verifies it is in StatusScanning, streams its
// promoted object through the configured AVScanner, and transitions the record:
//   - Clean verdict: transitions to StatusClean and returns (record, nil).
//   - Infected verdict: transitions to StatusQuarantined, deletes (or relocates
//     to QuarantinePrefix) the object, and returns (record, error wrapping ErrMalwareDetected).
//   - Oversized payload: leaves the record in StatusScanning fail-closed and returns ErrSizeExceeded.
//   - Scanner unavailability or I/O failure: leaves the record in StatusScanning
//     fail-closed and returns a retryable error wrapping ErrScannerUnavailable.
func (w *ScanWorker) ProcessScan(ctx context.Context, uploadID string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	id := strings.TrimSpace(uploadID)
	if id == "" {
		return Record{}, fmt.Errorf("%w: upload_id is required", ErrInvalidConfig)
	}

	rec, err := w.store.Get(ctx, id)
	if err != nil {
		return Record{}, err
	}
	if err := w.validateScanRecord(rec); err != nil {
		return Record{}, err
	}
	if err := w.checkScanSizeBounds(ctx, rec); err != nil {
		return rec, err
	}

	rc, err := w.objects.Get(ctx, rec.FinalKey)
	if err != nil {
		return rec, fmt.Errorf("upload: open promoted object: %w", err)
	}
	defer func() { _ = rc.Close() }()

	hasher := sha256.New()
	tee := io.TeeReader(&strictLimitReader{r: rc, remaining: w.maxScanBytes}, hasher)
	verdict, scanErr := w.scanner.Scan(ctx, tee)
	now := w.clock().UTC()

	if errors.Is(scanErr, ErrMalwareDetected) || (scanErr == nil && !verdict.Clean) {
		return w.handleInfected(ctx, rec, verdict.Signature, now)
	}
	if scanErr != nil {
		return rec, classifyScanError(ctx, scanErr)
	}
	if err := verifyScannedStream(ctx, tee, hasher.Sum, rec.SHA256); err != nil {
		return rec, err
	}

	updated, err := w.store.Transition(ctx, rec.ID, StatusScanning, StatusClean, TransitionPatch{
		UpdatedAt: now,
	})
	if err != nil {
		return Record{}, err
	}
	if w.onVerdict != nil {
		w.onVerdict(ctx, updated)
	}
	return updated, nil
}

func (w *ScanWorker) validateScanRecord(rec Record) error {
	if rec.Status != StatusScanning || rec.FinalKey == "" {
		return fmt.Errorf("%w: upload %q is %s", ErrInvalidState, rec.ID, rec.Status)
	}
	if err := validateKeyPath(rec.FinalKey); err != nil {
		return fmt.Errorf("%w: invalid final key for upload %q", ErrInvalidState, rec.ID)
	}
	if w.quarantinePrefix != "" && strings.HasPrefix(rec.FinalKey, w.quarantinePrefix+"/") {
		return fmt.Errorf("%w: upload %q is already under quarantine prefix", ErrInvalidState, rec.ID)
	}
	return nil
}

func (w *ScanWorker) checkScanSizeBounds(ctx context.Context, rec Record) error {
	if rec.SizeBytes > w.maxScanBytes {
		return fmt.Errorf("%w: record size %d exceeds %d bytes", ErrSizeExceeded, rec.SizeBytes, w.maxScanBytes)
	}
	if statter, ok := w.objects.(ObjectStatter); ok {
		size, err := statter.StatSize(ctx, rec.FinalKey)
		if err != nil {
			return fmt.Errorf("upload: stat promoted object: %w", err)
		}
		if size > w.maxScanBytes {
			return fmt.Errorf("%w: object size %d exceeds %d bytes", ErrSizeExceeded, size, w.maxScanBytes)
		}
	}
	return nil
}

func verifyScannedStream(ctx context.Context, tee io.Reader, sumFn func([]byte) []byte, recordedSHA256 string) error {
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return classifyScanError(ctx, err)
	}
	if recordedSHA256 == "" {
		return nil
	}
	expectedHash, err := normalizeExpectedSHA256(recordedSHA256)
	if err != nil {
		return err
	}
	actualHash := hex.EncodeToString(sumFn(nil))
	if subtle.ConstantTimeCompare([]byte(actualHash), []byte(expectedHash)) != 1 {
		return ErrHashMismatch
	}
	return nil
}

func classifyScanError(ctx context.Context, scanErr error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(scanErr, ErrSizeExceeded) || errors.Is(scanErr, ErrScannerUnavailable) {
		return scanErr
	}
	return fmt.Errorf("%w: %w", ErrScannerUnavailable, scanErr)
}

func (w *ScanWorker) handleInfected(ctx context.Context, rec Record, signature string, now time.Time) (Record, error) {
	reason := sanitizeReason(signature, "malware detected")
	malwareErr := fmt.Errorf("%w: %s", ErrMalwareDetected, reason)

	if w.quarantinePrefix != "" {
		return w.relocateToQuarantine(ctx, rec, reason, malwareErr, now)
	}

	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCleanupTimeout)
	defer cancel()

	updated, err := w.store.Transition(cleanupCtx, rec.ID, StatusScanning, StatusQuarantined, TransitionPatch{
		QuarantineReason: reason,
		UpdatedAt:        now,
	})
	if err != nil {
		return Record{}, err
	}
	delErr := deleteObjectIfExists(cleanupCtx, w.objects, rec.FinalKey)
	if w.onVerdict != nil {
		w.onVerdict(ctx, updated)
	}
	if delErr != nil {
		return updated, errors.Join(malwareErr, delErr)
	}
	return updated, malwareErr
}

func (w *ScanWorker) relocateToQuarantine(
	ctx context.Context,
	rec Record,
	reason string,
	malwareErr error,
	now time.Time,
) (Record, error) {
	if err := validateKeySegment(rec.ID); err != nil {
		return rec, fmt.Errorf("%w: record id is not a safe key segment", ErrInvalidState)
	}
	if rec.TenantID != "" {
		if err := validateKeySegment(rec.TenantID); err != nil {
			return rec, fmt.Errorf("%w: record tenant_id is not a safe key segment", ErrInvalidState)
		}
	}

	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCleanupTimeout)
	defer cancel()

	quarantineKey := buildScopedKey(w.quarantinePrefix, rec.TenantID, rec.ID, extForMIME(rec.DetectedMIME))
	if err := promoteQuarantineObject(cleanupCtx, w.objects, rec.FinalKey, quarantineKey, rec.SHA256); err != nil {
		return rec, fmt.Errorf("upload: relocate infected object to quarantine: %w", err)
	}

	handled := false
	defer func() {
		if !handled {
			_ = cleanupUncommittedObject(ctx, w.store, w.objects, rec.ID, quarantineKey, true)
		}
	}()

	updated, err := w.store.Transition(cleanupCtx, rec.ID, StatusScanning, StatusQuarantined, TransitionPatch{
		FinalKey:         quarantineKey,
		QuarantineReason: reason,
		UpdatedAt:        now,
	})
	if err != nil {
		delErr := cleanupUncommittedObject(ctx, w.store, w.objects, rec.ID, quarantineKey, errors.Is(err, ErrInvalidState))
		handled = true
		if delErr != nil {
			return Record{}, errors.Join(err, delErr)
		}
		return Record{}, err
	}
	handled = true

	delErr := deleteObjectIfExists(cleanupCtx, w.objects, rec.FinalKey)
	if w.onVerdict != nil {
		w.onVerdict(ctx, updated)
	}
	if delErr != nil {
		return updated, errors.Join(malwareErr, delErr)
	}
	return updated, malwareErr
}

func promoteQuarantineObject(ctx context.Context, objects ObjectStore, srcKey, dstKey, expectedSHA256 string) error {
	if ccStore, ok := objects.(CacheControlObjectStore); ok {
		err := ccStore.PromoteWithCacheControl(ctx, srcKey, dstKey, expectedSHA256, QuarantineCacheControl)
		if !errors.Is(err, ErrUnsupportedOperation) {
			return err
		}
	}
	return objects.Promote(ctx, srcKey, dstKey, expectedSHA256)
}

type strictLimitReader struct {
	r         io.Reader
	remaining int64
}

func (l *strictLimitReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			return 0, ErrSizeExceeded
		}
		return 0, err
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

// GCWorkerConfig configures a legal-hold-aware garbage collection worker.
type GCWorkerConfig struct {
	Store       Store
	Objects     ObjectStore
	LegalHold   LegalHoldChecker
	BatchSize   int
	OrphanGrace time.Duration
	Clock       Clock
}

// GCWorker sweeps expired pending staging slots and orphaned/deleted records
// while enforcing fail-closed LegalHoldChecker protection before any deletion.
type GCWorker struct {
	store       Store
	objects     ObjectStore
	legalHold   LegalHoldChecker
	batchSize   int
	orphanGrace time.Duration
	clock       Clock
}

// NewGCWorker validates cfg and constructs a concurrency-safe GCWorker.
func NewGCWorker(cfg GCWorkerConfig) (*GCWorker, error) {
	if cfg.Store == nil || cfg.Objects == nil {
		return nil, fmt.Errorf("%w: store and object store are required", ErrInvalidConfig)
	}
	if cfg.BatchSize < 0 || cfg.OrphanGrace < 0 {
		return nil, fmt.Errorf("%w: batch size and orphan grace must not be negative", ErrInvalidConfig)
	}
	batchSize := cfg.BatchSize
	if batchSize == 0 {
		batchSize = DefaultGCBatchSize
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	return &GCWorker{
		store:       cfg.Store,
		objects:     cfg.Objects,
		legalHold:   cfg.LegalHold,
		batchSize:   batchSize,
		orphanGrace: cfg.OrphanGrace,
		clock:       clock,
	}, nil
}

// Delete removes a single upload's storage object(s) and metadata record after
// consulting LegalHoldChecker fail-closed. Returns ErrLegalHoldActive if the
// record is held or if LegalHoldChecker returns an error.
func (w *GCWorker) Delete(ctx context.Context, uploadID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	id := strings.TrimSpace(uploadID)
	if id == "" {
		return fmt.Errorf("%w: upload_id is required", ErrInvalidConfig)
	}
	rec, err := w.store.Get(ctx, id)
	if err != nil {
		return err
	}
	held, holdErr := w.checkLegalHold(ctx, rec)
	if holdErr != nil {
		return fmt.Errorf("%w: %w", ErrLegalHoldActive, holdErr)
	}
	if held {
		return ErrLegalHoldActive
	}
	return w.purgeRecord(ctx, rec, w.clock().UTC())
}

// RunOnce executes one bounded garbage-collection sweep across expired pending
// staging records and orphaned/deleted/expired-retention records, consulting
// LegalHoldChecker fail-closed before every deletion.
func (w *GCWorker) RunOnce(ctx context.Context) (GCReport, error) {
	if err := ctx.Err(); err != nil {
		return GCReport{}, err
	}
	now := w.clock().UTC()
	var report GCReport
	var errs []error

	expired, err := w.store.ListExpired(ctx, now, w.batchSize)
	if err != nil {
		report.Errors++
		return report, fmt.Errorf("upload: list expired records: %w", err)
	}

	seen := make(map[string]struct{}, len(expired))
	if batchErr := w.sweepBatch(ctx, expired, now, seen, &report, &report.ExpiredDeleted); batchErr != nil {
		errs = append(errs, batchErr)
		if ctx.Err() != nil {
			return report, errors.Join(errs...)
		}
	}

	orphans, err := w.store.ListOrphaned(ctx, now.Add(-w.orphanGrace), w.batchSize)
	if err != nil {
		report.Errors++
		errs = append(errs, fmt.Errorf("upload: list orphaned records: %w", err))
		return report, errors.Join(errs...)
	}

	if batchErr := w.sweepBatch(ctx, orphans, now, seen, &report, &report.OrphansDeleted); batchErr != nil {
		errs = append(errs, batchErr)
	}

	return report, errors.Join(errs...)
}

func (w *GCWorker) sweepBatch(
	ctx context.Context,
	candidates []Record,
	now time.Time,
	seen map[string]struct{},
	report *GCReport,
	deletedCount *int,
) error {
	var errs []error
	for _, rec := range candidates {
		if _, dup := seen[rec.ID]; dup {
			continue
		}
		seen[rec.ID] = struct{}{}
		deleted, recErr := w.sweepCandidate(ctx, rec, now, report)
		if deleted {
			*deletedCount++
		}
		if recErr != nil {
			errs = append(errs, recErr)
			if ctx.Err() != nil {
				break
			}
		}
	}
	return errors.Join(errs...)
}

func (w *GCWorker) sweepCandidate(ctx context.Context, rec Record, now time.Time, report *GCReport) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	held, holdErr := w.checkLegalHold(ctx, rec)
	if holdErr != nil {
		report.SkippedLegalHold++
		report.Errors++
		return false, fmt.Errorf("%w: %w", ErrLegalHoldActive, holdErr)
	}
	if held {
		report.SkippedLegalHold++
		return false, nil
	}
	if err := w.purgeRecord(ctx, rec, now); err != nil {
		if errors.Is(err, ErrInvalidState) || errors.Is(err, ErrNotFound) {
			return false, nil
		}
		report.Errors++
		return false, err
	}
	return true, nil
}

func (w *GCWorker) checkLegalHold(ctx context.Context, rec Record) (bool, error) {
	if w.legalHold == nil {
		return false, nil
	}
	return w.legalHold.HasLegalHold(ctx, rec)
}

func (w *GCWorker) purgeRecord(ctx context.Context, rec Record, now time.Time) error {
	if rec.Status != StatusDeleted {
		if _, err := w.store.Transition(ctx, rec.ID, rec.Status, StatusDeleted, TransitionPatch{
			UpdatedAt: now,
		}); err != nil {
			return err
		}
	}
	var delErrs []error
	if err := deleteObjectIfExists(ctx, w.objects, rec.StagingKey); err != nil {
		delErrs = append(delErrs, err)
	}
	if rec.FinalKey != "" && rec.FinalKey != rec.StagingKey {
		if err := deleteObjectIfExists(ctx, w.objects, rec.FinalKey); err != nil {
			delErrs = append(delErrs, err)
		}
	}
	if err := errors.Join(delErrs...); err != nil {
		return err
	}
	if err := w.store.Delete(ctx, rec.ID); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}
