// SPDX-License-Identifier: MIT

package upload

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// MemoryStore is a thread-safe, zero-dependency in-memory Store implementation
// intended for deterministic unit testing and local development.
type MemoryStore struct {
	mu      sync.RWMutex
	records map[string]Record
}

var _ Store = (*MemoryStore)(nil)

// NewMemoryStore initializes an empty thread-safe MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		records: make(map[string]Record),
	}
}

// Create inserts a new upload record, normalizing timestamps to UTC.
func (s *MemoryStore) Create(ctx context.Context, record Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(record.ID) == "" || !record.Status.Valid() {
		return fmt.Errorf("%w: record ID and valid status are required", ErrInvalidConfig)
	}
	record = normalizeRecordTimes(record)

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.records[record.ID]; exists {
		return fmt.Errorf("%w: record %q already exists", ErrInvalidState, record.ID)
	}
	s.records[record.ID] = record
	return nil
}

// Get retrieves an upload record by ID, returning ErrNotFound when absent.
func (s *MemoryStore) Get(ctx context.Context, id string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	s.mu.RLock()
	rec, ok := s.records[id]
	s.mu.RUnlock()
	if !ok {
		return Record{}, ErrNotFound
	}
	return rec, nil
}

// Transition atomically verifies the current status equals from and CanTransition(from, to),
// applies patch fields, updates status to to, and returns the updated Record.
func (s *MemoryStore) Transition(ctx context.Context, id string, from, to Status, patch TransitionPatch) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if !CanTransition(from, to) {
		return Record{}, fmt.Errorf("%w: %s -> %s", ErrInvalidState, from, to)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	if rec.Status != from {
		return Record{}, fmt.Errorf("%w: expected %s, got %s", ErrInvalidState, from, rec.Status)
	}
	applyTransitionPatch(&rec, patch)
	rec.Status = to
	s.records[id] = rec
	return rec, nil
}

// ListExpired returns up to limit StatusPending records whose ExpiresAt <= before,
// ordered deterministically by (ExpiresAt, CreatedAt, ID).
func (s *MemoryStore) ListExpired(ctx context.Context, before time.Time, limit int) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cutoff := before.UTC()
	limit = resolveBatchLimit(limit)

	s.mu.RLock()
	var out []Record
	for _, rec := range s.records {
		if rec.Status == StatusPending && !rec.ExpiresAt.IsZero() && !rec.ExpiresAt.After(cutoff) {
			out = append(out, rec)
		}
	}
	s.mu.RUnlock()

	slices.SortFunc(out, compareExpiredRecords)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ListOrphaned returns up to limit non-pending records eligible for garbage collection
// at or before cutoff, ordered deterministically by (UpdatedAt, CreatedAt, ID).
func (s *MemoryStore) ListOrphaned(ctx context.Context, before time.Time, limit int) ([]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cutoff := before.UTC()
	limit = resolveBatchLimit(limit)

	s.mu.RLock()
	var out []Record
	for _, rec := range s.records {
		if isOrphanEligible(rec, cutoff) {
			out = append(out, rec)
		}
	}
	s.mu.RUnlock()

	slices.SortFunc(out, compareOrphanedRecords)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Delete removes record id from the in-memory store, returning ErrNotFound when absent.
func (s *MemoryStore) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	_, ok := s.records[id]
	if ok {
		delete(s.records, id)
	}
	s.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	return nil
}

func isOrphanEligible(rec Record, cutoff time.Time) bool {
	switch rec.Status {
	case StatusDeleted, StatusRejected, StatusQuarantined:
		return !rec.UpdatedAt.After(cutoff)
	case StatusClean:
		return !rec.ExpiresAt.IsZero() && !rec.ExpiresAt.After(cutoff)
	default:
		return false
	}
}

func resolveBatchLimit(limit int) int {
	if limit <= 0 {
		return DefaultGCBatchSize
	}
	return limit
}

func applyTransitionPatch(rec *Record, patch TransitionPatch) {
	if patch.FinalKey != "" {
		rec.FinalKey = patch.FinalKey
	}
	if patch.DetectedMIME != "" {
		rec.DetectedMIME = patch.DetectedMIME
	}
	if patch.SizeBytes > 0 {
		rec.SizeBytes = patch.SizeBytes
	}
	if patch.SHA256 != "" {
		rec.SHA256 = patch.SHA256
	}
	if patch.QuarantineReason != "" {
		rec.QuarantineReason = patch.QuarantineReason
	}
	if patch.ExpiresAt != nil {
		rec.ExpiresAt = normalizeOptionalUTC(*patch.ExpiresAt)
	}
	if !patch.UpdatedAt.IsZero() {
		rec.UpdatedAt = patch.UpdatedAt.UTC()
	}
}

func normalizeRecordTimes(rec Record) Record {
	rec.CreatedAt = normalizeOptionalUTC(rec.CreatedAt)
	rec.UpdatedAt = normalizeOptionalUTC(rec.UpdatedAt)
	rec.ExpiresAt = normalizeOptionalUTC(rec.ExpiresAt)
	return rec
}

func normalizeOptionalUTC(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.UTC()
}

func compareExpiredRecords(a, b Record) int {
	if c := a.ExpiresAt.Compare(b.ExpiresAt); c != 0 {
		return c
	}
	if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
		return c
	}
	return cmp.Compare(a.ID, b.ID)
}

func compareOrphanedRecords(a, b Record) int {
	if c := a.UpdatedAt.Compare(b.UpdatedAt); c != 0 {
		return c
	}
	if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
		return c
	}
	return cmp.Compare(a.ID, b.ID)
}
