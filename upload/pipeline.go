// SPDX-License-Identifier: MIT

package upload

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/abeta-dev/go-libs/fileguard"
)

// PipelineConfig configures a staged secure upload Pipeline.
type PipelineConfig struct {
	Store            Store
	Objects          ObjectStore
	Policy           Policy
	Clock            Clock
	IDGenerator      IDGenerator
	MetadataStripper MetadataStripper
	EnqueueScan      ScanEnqueuer
}

// Pipeline orchestrates two-phase staged upload slot issuance (Stage) and
// deep content verification, optional metadata stripping, TOCTOU-safe atomic
// promotion, and optional AV scan job enqueueing (Complete).
type Pipeline struct {
	store         Store
	objects       ObjectStore
	policy        Policy
	allowedMIMEs  map[string]struct{}
	stagingPrefix string
	finalPrefix   string
	verifier      *fileguard.Verifier
	clock         Clock
	idGen         IDGenerator
	stripper      MetadataStripper
	enqueueScan   ScanEnqueuer
}

// NewPipeline validates cfg and constructs a reusable, concurrency-safe Pipeline.
func NewPipeline(cfg PipelineConfig) (*Pipeline, error) {
	if cfg.Store == nil || cfg.Objects == nil {
		return nil, fmt.Errorf("%w: store and object store are required", ErrInvalidConfig)
	}
	normPolicy, allowedSet, allowedList, err := normalizePolicy(cfg.Policy)
	if err != nil {
		return nil, err
	}

	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	idGen := cfg.IDGenerator
	if idGen == nil {
		idGen = defaultIDGenerator
	}

	fgOpts := make([]fileguard.Option, 0, len(normPolicy.FileGuardOptions)+3)
	fgOpts = append(fgOpts, normPolicy.FileGuardOptions...)
	fgOpts = append(fgOpts,
		fileguard.WithMaxPayloadBytes(normPolicy.MaxSizeBytes),
		fileguard.WithAllowedMIMEs(allowedList...),
		fileguard.WithRequireDeclaredMatch(true),
	)

	return &Pipeline{
		store:         cfg.Store,
		objects:       cfg.Objects,
		policy:        normPolicy,
		allowedMIMEs:  allowedSet,
		stagingPrefix: normPolicy.StagingPrefix,
		finalPrefix:   normPolicy.FinalPrefix,
		verifier:      fileguard.New(fgOpts...),
		clock:         clock,
		idGen:         idGen,
		stripper:      cfg.MetadataStripper,
		enqueueScan:   cfg.EnqueueScan,
	}, nil
}

func normalizePolicy(p Policy) (norm Policy, allowedSet map[string]struct{}, allowedList []string, err error) {
	if p.MaxSizeBytes < 0 || p.MaxSizeBytes == math.MaxInt64 || p.StageTTL < 0 || p.RetentionTTL < 0 {
		return Policy{}, nil, nil, fmt.Errorf("%w: size and duration limits are out of range", ErrInvalidConfig)
	}
	if p.MaxSizeBytes == 0 {
		p.MaxSizeBytes = DefaultMaxSizeBytes
	}
	if p.StageTTL == 0 {
		p.StageTTL = DefaultStageTTL
	}
	if strings.TrimSpace(p.StagingPrefix) == "" {
		p.StagingPrefix = DefaultStagingPrefix
	}
	if strings.TrimSpace(p.FinalPrefix) == "" {
		p.FinalPrefix = DefaultFinalPrefix
	}

	stagingPrefix, err := normalizeKeyPrefix(p.StagingPrefix)
	if err != nil {
		return Policy{}, nil, nil, fmt.Errorf("%w: invalid staging prefix", err)
	}
	if isPublicPrefix(stagingPrefix) {
		return Policy{}, nil, nil, fmt.Errorf("%w: staging prefix must not be under public/", ErrInvalidConfig)
	}
	finalPrefix, err := normalizeKeyPrefix(p.FinalPrefix)
	if err != nil {
		return Policy{}, nil, nil, fmt.Errorf("%w: invalid final prefix", err)
	}
	if prefixesOverlap(stagingPrefix, finalPrefix) {
		return Policy{}, nil, nil, fmt.Errorf("%w: staging and final prefixes must not overlap", ErrInvalidConfig)
	}
	p.StagingPrefix = stagingPrefix
	p.FinalPrefix = finalPrefix

	allowedSet, allowedList, err = normalizeAllowedMIMEs(p.AllowedMIMEs)
	if err != nil {
		return Policy{}, nil, nil, err
	}
	p.AllowedMIMEs = allowedList
	return p, allowedSet, allowedList, nil
}

func normalizeAllowedMIMEs(raw []string) (allowedSet map[string]struct{}, allowedList []string, err error) {
	if len(raw) == 0 {
		return nil, nil, fmt.Errorf("%w: at least one allowed MIME type is required", ErrInvalidConfig)
	}
	allowedSet = make(map[string]struct{}, len(raw))
	allowedList = make([]string, 0, len(raw))
	for _, entry := range raw {
		norm := normalizeMIME(entry)
		if norm == "" || !strings.Contains(norm, "/") {
			return nil, nil, fmt.Errorf("%w: invalid allowed MIME %q", ErrInvalidConfig, entry)
		}
		if _, dup := allowedSet[norm]; dup {
			continue
		}
		allowedSet[norm] = struct{}{}
		allowedList = append(allowedList, norm)
	}
	return allowedSet, allowedList, nil
}

func defaultIDGenerator() (string, error) {
	return strings.ToLower(rand.Text()), nil
}

// Stage validates req against policy, computes an isolated scoped staging key,
// presigns a POST policy form when supported (falling back cleanly to a
// Content-Length-bound PUT request for R2-compatible stores), and persists a
// StatusPending upload record.
func (p *Pipeline) Stage(ctx context.Context, req StageRequest) (StageResult, error) {
	if err := ctx.Err(); err != nil {
		return StageResult{}, err
	}
	validated, err := p.validateStageRequest(req)
	if err != nil {
		return StageResult{}, err
	}

	id, err := p.idGen()
	if err != nil {
		return StageResult{}, fmt.Errorf("upload: generate id: %w", err)
	}
	if err := validateKeySegment(id); err != nil {
		return StageResult{}, fmt.Errorf("%w: generated id is not a safe key segment", err)
	}

	now := p.clock().UTC()
	expiresAt := now.Add(p.policy.StageTTL)
	stagingKey := buildScopedKey(p.stagingPrefix, validated.TenantID, id, extForMIME(validated.DeclaredMIME))

	presign, err := p.presignStagingSlot(ctx, stagingKey, validated.DeclaredMIME, validated.SizeBytes, expiresAt)
	if err != nil {
		return StageResult{}, err
	}

	rec := Record{
		ID:           id,
		OwnerID:      validated.OwnerID,
		TenantID:     validated.TenantID,
		StagingKey:   stagingKey,
		DeclaredMIME: validated.DeclaredMIME,
		Filename:     validated.Filename,
		SizeBytes:    validated.SizeBytes,
		Status:       StatusPending,
		CreatedAt:    now,
		UpdatedAt:    now,
		ExpiresAt:    expiresAt,
	}
	if err := p.store.Create(ctx, rec); err != nil {
		return StageResult{}, err
	}
	presign.Record = rec
	return presign, nil
}

func (p *Pipeline) validateStageRequest(req StageRequest) (StageRequest, error) {
	ownerID := strings.TrimSpace(req.OwnerID)
	if ownerID == "" || len(ownerID) > maxOwnerIDBytes || !utf8.ValidString(ownerID) || strings.IndexFunc(ownerID, isUnsafeTextRune) >= 0 {
		return StageRequest{}, fmt.Errorf("%w: valid owner_id is required", ErrInvalidConfig)
	}
	tenantID := strings.TrimSpace(req.TenantID)
	if tenantID != "" {
		if err := validateKeySegment(tenantID); err != nil {
			return StageRequest{}, fmt.Errorf("%w: invalid tenant_id", err)
		}
	}
	filename, err := sanitizeFilename(req.Filename)
	if err != nil {
		return StageRequest{}, err
	}
	declaredMIME := normalizeMIME(req.DeclaredMIME)
	if _, ok := p.allowedMIMEs[declaredMIME]; !ok {
		return StageRequest{}, fmt.Errorf("%w: %q", ErrInvalidMIME, declaredMIME)
	}
	if err := validateFilenameForMIME(filename, declaredMIME); err != nil {
		return StageRequest{}, err
	}
	if req.SizeBytes <= 0 {
		return StageRequest{}, fmt.Errorf("%w: size_bytes must be positive", ErrInvalidConfig)
	}
	if req.SizeBytes > p.policy.MaxSizeBytes {
		return StageRequest{}, fmt.Errorf("%w: %d > %d", ErrSizeExceeded, req.SizeBytes, p.policy.MaxSizeBytes)
	}
	return StageRequest{
		OwnerID:      ownerID,
		TenantID:     tenantID,
		Filename:     filename,
		DeclaredMIME: declaredMIME,
		SizeBytes:    req.SizeBytes,
	}, nil
}

func (p *Pipeline) presignStagingSlot(
	ctx context.Context,
	stagingKey, declaredMIME string,
	sizeBytes int64,
	defaultExpiry time.Time,
) (StageResult, error) {
	if poster, ok := p.objects.(PostPresigner); ok && poster.SupportsPresignPost() {
		post, err := poster.PresignPost(ctx, stagingKey, declaredMIME, 1, p.policy.MaxSizeBytes, p.policy.StageTTL)
		if err == nil {
			exp := post.ExpiresAt
			if exp.IsZero() {
				exp = defaultExpiry
			}
			return StageResult{
				Method:    PresignPOST,
				URL:       post.URL,
				Fields:    maps.Clone(post.Fields),
				ExpiresAt: exp.UTC(),
			}, nil
		}
		if !errors.Is(err, ErrUnsupportedOperation) {
			return StageResult{}, err
		}
	}

	if ccPresigner, ok := p.objects.(CacheControlPresigner); ok {
		put, err := ccPresigner.PresignPutWithCacheControl(
			ctx, stagingKey, declaredMIME, sizeBytes, QuarantineCacheControl, p.policy.StageTTL,
		)
		if err == nil {
			return buildPutStageResult(put, defaultExpiry), nil
		}
		if !errors.Is(err, ErrUnsupportedOperation) {
			return StageResult{}, err
		}
	}

	put, err := p.objects.PresignPutWithLength(ctx, stagingKey, declaredMIME, sizeBytes, p.policy.StageTTL)
	if err != nil {
		return StageResult{}, err
	}
	return buildPutStageResult(put, defaultExpiry), nil
}

func buildPutStageResult(put PresignedPut, defaultExpiry time.Time) StageResult {
	exp := put.ExpiresAt
	if exp.IsZero() {
		exp = defaultExpiry
	}
	return StageResult{
		Method:    PresignPUT,
		URL:       put.URL,
		Headers:   maps.Clone(put.Headers),
		ExpiresAt: exp.UTC(),
	}
}

// Complete fetches the staged object within policy bounds, verifies its digest
// and deep content via fileguard.Verifier, optionally strips embedded metadata,
// promotes the object atomically to the final prefix, deletes staging remnants,
// transitions the record to StatusScanning or StatusClean, and optionally
// invokes EnqueueScan.
func (p *Pipeline) Complete(ctx context.Context, req CompleteRequest) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	rec, expectedHash, now, err := p.loadPendingRecord(ctx, req)
	if err != nil {
		return Record{}, err
	}

	data, err := p.fetchBoundedStaged(ctx, rec)
	if err != nil {
		return Record{}, err
	}

	stagedHash := sha256Hex(data)
	if expectedHash != "" && subtle.ConstantTimeCompare([]byte(stagedHash), []byte(expectedHash)) != 1 {
		p.rejectStaged(ctx, rec, "SHA-256 digest mismatch")
		return Record{}, ErrHashMismatch
	}

	fgRes, err := p.verifier.Verify(data, rec.DeclaredMIME)
	if err != nil {
		p.rejectStaged(ctx, rec, err.Error())
		return Record{}, mapFileGuardError(err)
	}

	finalKey, finalHash, finalSize, err := p.promoteVerified(ctx, rec, data, stagedHash, fgRes.DetectedMIME)
	if err != nil {
		return Record{}, err
	}

	handled := false
	defer func() {
		if !handled {
			_ = cleanupUncommittedObject(ctx, p.store, p.objects, rec.ID, finalKey, true)
		}
	}()

	updated, err := p.finalizePromotion(ctx, rec, finalKey, fgRes.DetectedMIME, finalHash, finalSize, now)
	handled = true
	return updated, err
}

func (p *Pipeline) loadPendingRecord(ctx context.Context, req CompleteRequest) (Record, string, time.Time, error) {
	uploadID := strings.TrimSpace(req.UploadID)
	if uploadID == "" {
		return Record{}, "", time.Time{}, fmt.Errorf("%w: upload_id is required", ErrInvalidConfig)
	}
	expectedHash, err := normalizeExpectedSHA256(req.ExpectedSHA256)
	if err != nil {
		return Record{}, "", time.Time{}, err
	}
	rec, err := p.store.Get(ctx, uploadID)
	if err != nil {
		return Record{}, "", time.Time{}, err
	}
	ownerID := strings.TrimSpace(req.OwnerID)
	if rec.OwnerID != "" && ownerID != rec.OwnerID {
		return Record{}, "", time.Time{}, ErrNotFound
	}
	tenantID := strings.TrimSpace(req.TenantID)
	if tenantID != rec.TenantID {
		return Record{}, "", time.Time{}, ErrNotFound
	}
	if rec.Status != StatusPending {
		return Record{}, "", time.Time{}, fmt.Errorf("%w: record is %s", ErrInvalidState, rec.Status)
	}
	if err := p.validatePendingRecordKeys(rec); err != nil {
		return Record{}, "", time.Time{}, err
	}
	now := p.clock().UTC()
	if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
		return Record{}, "", time.Time{}, fmt.Errorf("%w: staging slot expired", ErrInvalidState)
	}
	return rec, expectedHash, now, nil
}

func (p *Pipeline) validatePendingRecordKeys(rec Record) error {
	if err := validateKeySegment(rec.ID); err != nil {
		return fmt.Errorf("%w: record id is not a safe key segment", ErrInvalidState)
	}
	if rec.TenantID != "" {
		if err := validateKeySegment(rec.TenantID); err != nil {
			return fmt.Errorf("%w: record tenant_id is not a safe key segment", ErrInvalidState)
		}
	}
	if err := validateKeyPath(rec.StagingKey); err != nil || !strings.HasPrefix(rec.StagingKey, expectedPrefixDir(p.stagingPrefix, rec.TenantID)) {
		return fmt.Errorf("%w: staging key violates configured staging prefix", ErrInvalidState)
	}
	return nil
}

func (p *Pipeline) fetchBoundedStaged(ctx context.Context, rec Record) ([]byte, error) {
	if statter, ok := p.objects.(ObjectStatter); ok {
		size, err := statter.StatSize(ctx, rec.StagingKey)
		if err != nil {
			return nil, err
		}
		if size > p.policy.MaxSizeBytes {
			p.rejectStaged(ctx, rec, "staged payload exceeds maximum size")
			return nil, fmt.Errorf("%w: exceeds %d bytes", ErrSizeExceeded, p.policy.MaxSizeBytes)
		}
	}

	rc, err := p.objects.Get(ctx, rec.StagingKey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()

	data, err := readBoundedPayload(ctx, rc, p.policy.MaxSizeBytes)
	if errors.Is(err, ErrSizeExceeded) {
		p.rejectStaged(ctx, rec, "staged payload exceeds maximum size")
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("upload: read staged object: %w", err)
	}
	return data, nil
}

func readBoundedPayload(ctx context.Context, r io.Reader, maxBytes int64) ([]byte, error) {
	const chunkBytes = 32 * 1024
	var out bytes.Buffer
	var buf [chunkBytes]byte

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := maxBytes - int64(out.Len())
		readCap := min(int64(len(buf)), remaining+1)
		n, err := r.Read(buf[:readCap])
		if n > 0 {
			if int64(out.Len())+int64(n) > maxBytes {
				return nil, fmt.Errorf("%w: exceeds %d bytes", ErrSizeExceeded, maxBytes)
			}
			out.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			return out.Bytes(), nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func (p *Pipeline) promoteVerified(
	ctx context.Context,
	rec Record,
	data []byte,
	stagedHash, detectedMIME string,
) (finalKey, finalHash string, finalSize int64, err error) {
	finalKey = buildScopedKey(p.finalPrefix, rec.TenantID, rec.ID, extForMIME(detectedMIME))
	if p.stripper == nil {
		if err := p.objects.Promote(ctx, rec.StagingKey, finalKey, stagedHash); err != nil {
			if errors.Is(err, ErrHashMismatch) {
				p.rejectStaged(ctx, rec, "staged payload changed during promotion")
			}
			return "", "", 0, err
		}
		return finalKey, stagedHash, int64(len(data)), nil
	}

	stripped, err := p.stripper(bytes.Clone(data), detectedMIME)
	if err != nil {
		p.rejectStaged(ctx, rec, "metadata stripping failed")
		return "", "", 0, fmt.Errorf("upload: metadata stripping failed: %w", err)
	}
	if _, err := p.verifier.Verify(stripped, detectedMIME); err != nil {
		p.rejectStaged(ctx, rec, err.Error())
		return "", "", 0, mapFileGuardError(err)
	}
	if err := p.objects.Put(ctx, finalKey, detectedMIME, bytes.NewReader(stripped)); err != nil {
		return "", "", 0, err
	}
	return finalKey, sha256Hex(stripped), int64(len(stripped)), nil
}

func (p *Pipeline) finalizePromotion(
	ctx context.Context,
	rec Record,
	finalKey, detectedMIME, finalHash string,
	finalSize int64,
	now time.Time,
) (Record, error) {
	target := StatusClean
	if p.policy.RequireAVScan {
		target = StatusScanning
	}
	var nextExpires time.Time
	if p.policy.RetentionTTL > 0 {
		nextExpires = now.Add(p.policy.RetentionTTL)
	}

	updated, err := p.store.Transition(ctx, rec.ID, StatusPending, target, TransitionPatch{
		FinalKey:     finalKey,
		DetectedMIME: detectedMIME,
		SizeBytes:    finalSize,
		SHA256:       finalHash,
		ExpiresAt:    &nextExpires,
		UpdatedAt:    now,
	})
	if err != nil {
		if delErr := cleanupUncommittedObject(ctx, p.store, p.objects, rec.ID, finalKey, errors.Is(err, ErrInvalidState)); delErr != nil {
			return Record{}, errors.Join(err, delErr)
		}
		return Record{}, err
	}

	_ = deleteObjectBestEffort(ctx, p.objects, rec.StagingKey)

	if target == StatusScanning && p.enqueueScan != nil {
		if err := p.enqueueScan(ctx, updated); err != nil {
			return updated, fmt.Errorf("upload: enqueue scan: %w", err)
		}
	}
	return updated, nil
}

func (p *Pipeline) rejectStaged(ctx context.Context, rec Record, reason string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCleanupTimeout)
	defer cancel()
	_ = deleteObjectIfExists(cleanupCtx, p.objects, rec.StagingKey)
	_, _ = p.store.Transition(cleanupCtx, rec.ID, StatusPending, StatusRejected, TransitionPatch{
		QuarantineReason: sanitizeReason(reason, "upload rejected"),
		UpdatedAt:        p.clock().UTC(),
	})
}

func cleanupUncommittedObject(
	ctx context.Context,
	store Store,
	objects ObjectStore,
	uploadID, objectKey string,
	checkActiveOwner bool,
) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCleanupTimeout)
	defer cancel()
	if checkActiveOwner {
		if cur, getErr := store.Get(cleanupCtx, uploadID); getErr == nil && cur.FinalKey == objectKey && isActiveFinalStatus(cur.Status) {
			return nil
		}
	}
	return deleteObjectIfExists(cleanupCtx, objects, objectKey)
}

func isActiveFinalStatus(s Status) bool {
	return s == StatusScanning || s == StatusClean || s == StatusQuarantined
}

func deleteObjectBestEffort(ctx context.Context, objects ObjectStore, key string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultCleanupTimeout)
	defer cancel()
	return deleteObjectIfExists(cleanupCtx, objects, key)
}

func deleteObjectIfExists(ctx context.Context, objects ObjectStore, key string) error {
	if key == "" {
		return nil
	}
	err := objects.Delete(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func mapFileGuardError(err error) error {
	switch {
	case errors.Is(err, fileguard.ErrPayloadTooLarge):
		return fmt.Errorf("%w: %w", ErrSizeExceeded, err)
	case errors.Is(err, fileguard.ErrMIMEMismatch), errors.Is(err, fileguard.ErrUnsupportedType):
		return fmt.Errorf("%w: %w", ErrInvalidMIME, err)
	default:
		return fmt.Errorf("upload: content verification failed: %w", err)
	}
}
