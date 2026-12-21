package audit

import (
	"bytes"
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

// ChainLocker is an optional capability interface implemented by Store adapters
// (such as PostgreSQL audit/pgstore.Store) that serialize tail lookup and append
// atomically across multiple replicas using a database-level per-tenant lock
// (for example, pg_advisory_xact_lock).
//
// When LockTenant returns locked=true, the adapter executed fn with a transaction-bound
// Store and the recorder bypasses in-process tail caching for that call. Returning
// locked=false falls back to the recorder's per-tenant in-process lock and tail cache.
type ChainLocker interface {
	LockTenant(ctx context.Context, tenantID string, fn func(tx Store) error) (locked bool, err error)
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
// Passing an unsupported version fails closed in NewRecorder with ErrUnsupportedHashVersion.
func WithHashVersion(v HashVersion) RecorderOption {
	return func(c *storeRecorderConfig) {
		c.hashVersion = v
	}
}

type tenantLock struct {
	sem  chan struct{}
	refs int
}

type tenantState struct {
	loaded   bool
	lastHash string
	lastTime time.Time
	lastID   uuid.UUID
}

type storeRecorder struct {
	store               Store
	pool                *workerpool.Pool
	logger              *slog.Logger
	queueFullPolicy     QueueFullPolicy
	syncFallbackTimeout time.Duration
	codec               hashCodec

	mu     sync.Mutex
	locks  map[string]*tenantLock
	states map[string]*tenantState
}

// NewRecorder creates a driver-agnostic audit Recorder backed by any Store adapter.
// By default it computes HashVersionV2 chains, loads cold tail hashes from store.LastHash,
// serializes chain updates per tenant under context-cancelable ref-counted semaphores
// (or via Store's optional ChainLocker for multi-replica database serialization), and only
// advances tail state after store.Append commits cleanly.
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

	codec, err := lookupHashCodec(cfg.hashVersion)
	if err != nil {
		return nil, err
	}

	return &storeRecorder{
		store:               store,
		pool:                workerpool.New(cfg.workers, cfg.queueSize, workerpool.WithLogger(cfg.logger)),
		logger:              cfg.logger,
		queueFullPolicy:     cfg.queueFullPolicy,
		syncFallbackTimeout: cfg.syncFallbackTimeout,
		codec:               codec,
		locks:               make(map[string]*tenantLock),
		states:              make(map[string]*tenantState),
	}, nil
}

func (r *storeRecorder) acquireTenantLock(ctx context.Context, tenantID string) (func(), error) {
	r.mu.Lock()
	tl := r.locks[tenantID]
	if tl == nil {
		tl = &tenantLock{sem: make(chan struct{}, 1)}
		r.locks[tenantID] = tl
	}
	tl.refs++
	r.mu.Unlock()

	releaseRef := func() {
		r.mu.Lock()
		tl.refs--
		if tl.refs == 0 {
			delete(r.locks, tenantID)
		}
		r.mu.Unlock()
	}

	select {
	case tl.sem <- struct{}{}:
		return func() {
			<-tl.sem
			releaseRef()
		}, nil
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	}
}

func (r *storeRecorder) tenantState(tenantID string) *tenantState {
	r.mu.Lock()
	st := r.states[tenantID]
	if st == nil {
		st = &tenantState{}
		r.states[tenantID] = st
	}
	r.mu.Unlock()
	return st
}

func normalizeMonotonicEvent(st *tenantState, event Event, explicitPrev bool) Event {
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	event.CreatedAt = event.CreatedAt.UTC().Truncate(time.Microsecond)
	if event.ID == uuid.Nil {
		event.ID = uuid.Must(uuid.NewV7())
	}
	if !explicitPrev && !st.lastTime.IsZero() {
		if event.CreatedAt.Before(st.lastTime) {
			event.CreatedAt = st.lastTime
		}
		if event.CreatedAt.Equal(st.lastTime) && bytes.Compare(event.ID[:], st.lastID[:]) <= 0 {
			event.CreatedAt = st.lastTime.Add(time.Microsecond)
		}
	}
	return event
}

func buildPreparedEvent(event Event, prevHash, hash, versionTag string) Event {
	prepared := cloneEvent(event)
	prepared.PrevHash = prevHash
	prepared.Hash = hash
	if prepared.Metadata == nil {
		prepared.Metadata = make(map[string]string, 3)
	}
	prepared.Metadata["prev_hash"] = prevHash
	prepared.Metadata["hash"] = hash
	prepared.Metadata[MetadataHashVersionKey] = versionTag
	return prepared
}

func (r *storeRecorder) recordLocked(ctx context.Context, store Store, st *tenantState, event Event, freshTail bool) error {
	explicitPrev := event.PrevHash != ""
	event = normalizeMonotonicEvent(st, event, explicitPrev)

	prevHash := event.PrevHash
	if !explicitPrev {
		if freshTail || !st.loaded {
			tail, err := store.LastHash(ctx, event.TenantID)
			if err != nil {
				return fmt.Errorf("audit: failed to load tail hash: %w", err)
			}
			st.lastHash = tail
			st.loaded = true
		}
		prevHash = st.lastHash
	}

	hash, err := r.codec.compute(prevHash, event)
	if err != nil {
		return err
	}

	prepared := buildPreparedEvent(event, prevHash, hash, r.codec.tag)
	if err := store.Append(ctx, prepared); err != nil {
		return fmt.Errorf("audit: failed to append event: %w", err)
	}

	if !explicitPrev {
		st.lastHash = hash
		st.loaded = true
		st.lastTime = prepared.CreatedAt
		st.lastID = prepared.ID
	}
	return nil
}

// Record synchronously chains and persists event through the underlying Store.
func (r *storeRecorder) Record(ctx context.Context, event Event) error {
	unlock, err := r.acquireTenantLock(ctx, event.TenantID)
	if err != nil {
		return err
	}
	defer unlock()

	st := r.tenantState(event.TenantID)
	if event.PrevHash == "" {
		if locker, ok := r.store.(ChainLocker); ok {
			locked, lockErr := locker.LockTenant(ctx, event.TenantID, func(tx Store) error {
				return r.recordLocked(ctx, tx, st, event, true)
			})
			if locked {
				return lockErr
			}
		}
	}
	return r.recordLocked(ctx, r.store, st, event, false)
}

// RecordAsync dispatches an audit record into the bounded workerpool according to QueueFullPolicy.
func (r *storeRecorder) RecordAsync(event Event) error {
	return submitAuditAsync(r.pool, r.logger, r.queueFullPolicy, r.syncFallbackTimeout, event, r.Record)
}

// Close gracefully drains and stops the background worker pool.
func (r *storeRecorder) Close() {
	r.pool.StopWait()
}
