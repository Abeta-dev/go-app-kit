package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"sync"
	"time"

	"github.com/abeta-dev/go-libs/workerpool"
	"github.com/google/uuid"
)

// ErrMissingStore is returned by NewRecorder when store is nil.
var ErrMissingStore = errors.New("audit: store is required")

// Store is the driver-agnostic persistence adapter for hash-chained audit events.
// Implementations (such as MemoryStore, audit/pgstore.Store, MongoDB, or SQLite adapters)
// persist recorded events and expose cold-start tail hash lookup per tenant scope.
type Store interface {
	Append(ctx context.Context, event Event) error
	LastHash(ctx context.Context, tenantID string) (string, error)
}

// MemoryStore is a thread-safe in-memory implementation of Store suitable for unit
// testing and lightweight single-process deployments.
type MemoryStore struct {
	mu         sync.RWMutex
	events     []Event
	lastHashes map[string]string
}

var _ Store = (*MemoryStore)(nil)

// NewMemoryStore initializes an empty thread-safe MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		lastHashes: make(map[string]string),
	}
}

// Append stores a defensive copy of event and records its hash as the tail for event.TenantID.
func (m *MemoryStore) Append(ctx context.Context, event Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cloned := cloneEvent(event)
	_, hash := ResolveEventHashes(cloned)

	m.mu.Lock()
	m.events = append(m.events, cloned)
	if hash != "" {
		m.lastHashes[cloned.TenantID] = hash
	}
	m.mu.Unlock()
	return nil
}

// LastHash returns the most recently appended event hash for tenantID, or "" if none exists.
func (m *MemoryStore) LastHash(ctx context.Context, tenantID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	m.mu.RLock()
	h := m.lastHashes[tenantID]
	m.mu.RUnlock()
	return h, nil
}

// Events returns defensive copies of all recorded events in append order.
func (m *MemoryStore) Events() []Event {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]Event, len(m.events))
	for i := range m.events {
		out[i] = cloneEvent(m.events[i])
	}
	return out
}

// EventsByTenant returns defensive copies of recorded events belonging to tenantID in append order.
func (m *MemoryStore) EventsByTenant(tenantID string) []Event {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var out []Event
	for i := range m.events {
		if m.events[i].TenantID == tenantID {
			out = append(out, cloneEvent(m.events[i]))
		}
	}
	return out
}

func deepCloneAny(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return deepCloneMap(val)
	case []any:
		if val == nil {
			return []any(nil)
		}
		out := make([]any, len(val))
		for i := range val {
			out[i] = deepCloneAny(val[i])
		}
		return out
	default:
		return v
	}
}

func deepCloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = deepCloneAny(v)
	}
	return out
}

func cloneEvent(event Event) Event {
	cp := event
	cp.BeforeState = deepCloneMap(event.BeforeState)
	cp.AfterState = deepCloneMap(event.AfterState)
	if event.Diff != nil {
		cp.Diff = make(map[string]FieldDiff, len(event.Diff))
		for k, d := range event.Diff {
			cp.Diff[k] = FieldDiff{
				Old: deepCloneAny(d.Old),
				New: deepCloneAny(d.New),
			}
		}
	}
	if event.Metadata != nil {
		cp.Metadata = maps.Clone(event.Metadata)
	}
	return cp
}

// RecorderOption configures a driver-agnostic Recorder constructed via NewRecorder.
type RecorderOption func(*storeRecorderConfig)

type storeRecorderConfig struct {
	workers             int
	queueSize           int
	logger              *slog.Logger
	queueFullPolicy     QueueFullPolicy
	syncFallbackTimeout time.Duration
	hashVersion         HashVersion
}

// WithWorkers configures the number of background async worker goroutines (default: 2).
func WithWorkers(workers int) RecorderOption {
	return func(c *storeRecorderConfig) {
		if workers > 0 {
			c.workers = workers
		}
	}
}

// WithQueueSize configures the bounded async queue capacity (default: 200).
func WithQueueSize(size int) RecorderOption {
	return func(c *storeRecorderConfig) {
		if size > 0 {
			c.queueSize = size
		}
	}
}

// WithLogger sets the structured logger used for async warnings and errors.
func WithLogger(logger *slog.Logger) RecorderOption {
	return func(c *storeRecorderConfig) {
		if logger != nil {
			c.logger = logger
		}
	}
}

// WithQueueFullPolicy configures overflow handling when the async queue is full (default: PolicyFallbackSync).
func WithQueueFullPolicy(policy QueueFullPolicy) RecorderOption {
	return func(c *storeRecorderConfig) {
		if policy != "" {
			c.queueFullPolicy = policy
		}
	}
}

// WithRecorderSyncFallbackTimeout configures the synchronous persist timeout under PolicyFallbackSync (default: 3s).
func WithRecorderSyncFallbackTimeout(d time.Duration) RecorderOption {
	return func(c *storeRecorderConfig) {
		if d > 0 {
			c.syncFallbackTimeout = d
		}
	}
}

// WithHashVersion selects HashVersionV1 or HashVersionV2 (default: HashVersionV2 for NewRecorder).
func WithHashVersion(v HashVersion) RecorderOption {
	return func(c *storeRecorderConfig) {
		if v == HashVersionV1 || v == HashVersionV2 {
			c.hashVersion = v
		}
	}
}

type storeRecorder struct {
	store               Store
	pool                *workerpool.Pool
	logger              *slog.Logger
	queueFullPolicy     QueueFullPolicy
	syncFallbackTimeout time.Duration
	hashVersion         HashVersion
	chainSem            chan struct{}
	loaded              map[string]bool
	lastHashes          map[string]string
}

// NewRecorder creates a driver-agnostic audit Recorder backed by any Store adapter.
// By default it computes HashVersionV2 chains, loads cold tail hashes from store.LastHash,
// serializes chain updates under a context-cancelable semaphore, and only advances in-memory
// tail state after store.Append commits cleanly.
func NewRecorder(store Store, opts ...RecorderOption) (Recorder, error) {
	if store == nil {
		return nil, ErrMissingStore
	}

	cfg := storeRecorderConfig{
		workers:             2,
		queueSize:           200,
		logger:              slog.Default(),
		queueFullPolicy:     PolicyFallbackSync,
		syncFallbackTimeout: DefaultSyncFallbackTimeout,
		hashVersion:         HashVersionV2,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return &storeRecorder{
		store:               store,
		pool:                workerpool.New(cfg.workers, cfg.queueSize, workerpool.WithLogger(cfg.logger)),
		logger:              cfg.logger,
		queueFullPolicy:     cfg.queueFullPolicy,
		syncFallbackTimeout: cfg.syncFallbackTimeout,
		hashVersion:         cfg.hashVersion,
		chainSem:            make(chan struct{}, 1),
		loaded:              make(map[string]bool),
		lastHashes:          make(map[string]string),
	}, nil
}

// Record synchronously chains and persists event through the underlying Store.
func (r *storeRecorder) Record(ctx context.Context, event Event) error {
	if event.ID == uuid.Nil {
		event.ID = uuid.New()
	}
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	event.CreatedAt = event.CreatedAt.UTC().Truncate(time.Microsecond)

	select {
	case r.chainSem <- struct{}{}:
		defer func() { <-r.chainSem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	prevHash := event.PrevHash
	if prevHash == "" {
		if !r.loaded[event.TenantID] {
			tail, err := r.store.LastHash(ctx, event.TenantID)
			if err != nil {
				return fmt.Errorf("audit: failed to load tail hash: %w", err)
			}
			r.lastHashes[event.TenantID] = tail
			r.loaded[event.TenantID] = true
		}
		prevHash = r.lastHashes[event.TenantID]
	}

	var hash string
	var err error
	if r.hashVersion == HashVersionV1 {
		hash = ComputeHash(prevHash, event)
	} else {
		hash, err = ComputeHashV2(prevHash, event)
		if err != nil {
			return err
		}
	}

	prepared := cloneEvent(event)
	prepared.PrevHash = prevHash
	prepared.Hash = hash
	if prepared.Metadata == nil {
		prepared.Metadata = make(map[string]string, 3)
	}
	prepared.Metadata["prev_hash"] = prevHash
	prepared.Metadata["hash"] = hash
	if r.hashVersion == HashVersionV2 {
		prepared.Metadata["hash_version"] = "v2"
	}

	if err := r.store.Append(ctx, prepared); err != nil {
		return fmt.Errorf("audit: failed to append event: %w", err)
	}

	r.lastHashes[event.TenantID] = hash
	r.loaded[event.TenantID] = true
	return nil
}

// RecordAsync dispatches an audit record into the bounded workerpool according to QueueFullPolicy.
func (r *storeRecorder) RecordAsync(event Event) error {
	return submitAuditAsync(r.pool, r.logger, r.queueFullPolicy, r.syncFallbackTimeout, event, r.Record)
}

// Close gracefully drains and stops the background worker pool.
func (r *storeRecorder) Close() {
	r.pool.StopWait()
}
