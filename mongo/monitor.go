package mongo

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.mongodb.org/mongo-driver/v2/event"
)

const (
	// DefaultMaxTrackedCommands bounds the distinct command names tracked individually
	// in MetricsMonitor before overflowing additional names into "_other".
	DefaultMaxTrackedCommands = 128
	// DefaultMaxTrackedPoolConns bounds live per-connection state entries tracked in
	// MetricsMonitor so missing close events or topology churn cannot grow heap unboundedly.
	DefaultMaxTrackedPoolConns = 65536

	maxCommandNameLen  = 64
	otherCommandBucket = "_other"
	unknownCommandName = "unknown"
)

// DefaultDurationBuckets returns a fresh copy of the default command latency histogram
// upper bounds (1ms through 10s).
func DefaultDurationBuckets() []time.Duration {
	return []time.Duration{
		1 * time.Millisecond,
		5 * time.Millisecond,
		10 * time.Millisecond,
		25 * time.Millisecond,
		50 * time.Millisecond,
		100 * time.Millisecond,
		250 * time.Millisecond,
		500 * time.Millisecond,
		1 * time.Second,
		2500 * time.Millisecond,
		5 * time.Second,
		10 * time.Second,
	}
}

// DurationBucket records the cumulative count of completed commands whose duration was
// less than or equal to UpperBound (Prometheus/OpenTelemetry le-bucket semantics).
type DurationBucket struct {
	UpperBound time.Duration
	Count      int64
}

// CommandMetrics captures execution counts and latency distribution for a single MongoDB command.
type CommandMetrics struct {
	Started            int64
	Succeeded          int64
	Failed             int64
	TotalDurationNanos int64
	MinDurationNanos   int64
	MaxDurationNanos   int64
	Buckets            []DurationBucket
}

// PoolMetrics captures point-in-time connection pool gauges and cumulative counters.
type PoolMetrics struct {
	InUse             int64
	Available         int64
	Created           int64
	Closed            int64
	WaitCount         int64
	WaitDurationNanos int64
	CheckOutFailed    int64
	PoolClearedTotal  int64
}

// MetricsSnapshot is an immutable point-in-time snapshot returned by MetricsMonitor.Snapshot.
type MetricsSnapshot struct {
	Started   int64
	Succeeded int64
	Failed    int64
	Commands  map[string]CommandMetrics
	Pool      PoolMetrics
}

// MonitorOption configures a MetricsMonitor.
type MonitorOption func(*MetricsMonitor)

// WithDurationBuckets configures custom cumulative histogram upper bounds for per-command
// latencies. Non-positive values are ignored, duplicates are removed, and bounds are sorted
// ascending; if no positive bounds remain, DefaultDurationBuckets is retained.
func WithDurationBuckets(bounds ...time.Duration) MonitorOption {
	return func(m *MetricsMonitor) {
		filtered := make([]time.Duration, 0, len(bounds))
		for _, b := range bounds {
			if b > 0 {
				filtered = append(filtered, b)
			}
		}
		if len(filtered) == 0 {
			return
		}
		slices.Sort(filtered)
		m.bounds = slices.Compact(filtered)
	}
}

// WithMaxTrackedCommands sets the maximum number of distinct command names tracked
// individually before additional command names aggregate into "_other". Non-positive
// values are ignored.
func WithMaxTrackedCommands(limit int) MonitorOption {
	return func(m *MetricsMonitor) {
		if limit > 0 {
			m.maxTrackedCommands = limit
		}
	}
}

type commandEntry struct {
	mu                 sync.Mutex
	started            int64
	succeeded          int64
	failed             int64
	totalDurationNanos int64
	minDurationNanos   int64
	maxDurationNanos   int64
	hasDuration        bool
	bucketCounts       []int64
}

func (e *commandEntry) recordStarted() {
	e.mu.Lock()
	e.started++
	e.mu.Unlock()
}

func (e *commandEntry) recordFinish(dur time.Duration, bounds []time.Duration, failed bool) {
	d := max(dur, 0)
	nanos := d.Nanoseconds()

	e.mu.Lock()
	if failed {
		e.failed++
	} else {
		e.succeeded++
	}
	e.totalDurationNanos += nanos
	if !e.hasDuration || nanos < e.minDurationNanos {
		e.minDurationNanos = nanos
	}
	if !e.hasDuration || nanos > e.maxDurationNanos {
		e.maxDurationNanos = nanos
	}
	e.hasDuration = true
	for i, ub := range bounds {
		if d <= ub {
			e.bucketCounts[i]++
		}
	}
	e.mu.Unlock()
}

func (e *commandEntry) snapshot(bounds []time.Duration) CommandMetrics {
	e.mu.Lock()
	buckets := make([]DurationBucket, len(bounds))
	for i, ub := range bounds {
		buckets[i] = DurationBucket{
			UpperBound: ub,
			Count:      e.bucketCounts[i],
		}
	}
	cm := CommandMetrics{
		Started:            e.started,
		Succeeded:          e.succeeded,
		Failed:             e.failed,
		TotalDurationNanos: e.totalDurationNanos,
		MinDurationNanos:   e.minDurationNanos,
		MaxDurationNanos:   e.maxDurationNanos,
		Buckets:            buckets,
	}
	e.mu.Unlock()
	return cm
}

type connKey struct {
	address string
	id      int64
}

type connState uint8

const (
	connStateUnknown connState = iota
	connStateAvailable
	connStateInUse
)

// MetricsMonitor collects MongoDB v2 command and connection-pool telemetry via
// event.CommandMonitor and event.PoolMonitor callbacks and exposes thread-safe,
// immutable point-in-time snapshots via Snapshot.
type MetricsMonitor struct {
	bounds              []time.Duration
	maxTrackedCommands  int
	maxTrackedPoolConns int

	cmdMu    sync.RWMutex
	commands map[string]*commandEntry

	poolCreated           atomic.Int64
	poolClosed            atomic.Int64
	poolWaitCount         atomic.Int64
	poolWaitDurationNanos atomic.Int64
	poolCheckOutFailed    atomic.Int64
	poolClearedTotal      atomic.Int64

	poolMu        sync.Mutex
	poolInUse     int64
	poolAvailable int64
	poolConns     map[connKey]connState
}

// NewMetricsMonitor creates a ready-to-use MetricsMonitor.
func NewMetricsMonitor(opts ...MonitorOption) *MetricsMonitor {
	m := &MetricsMonitor{
		bounds:              DefaultDurationBuckets(),
		maxTrackedCommands:  DefaultMaxTrackedCommands,
		maxTrackedPoolConns: DefaultMaxTrackedPoolConns,
		commands:            make(map[string]*commandEntry),
		poolConns:           make(map[connKey]connState),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

// CommandMonitor returns a MongoDB driver event.CommandMonitor wired to m.
// A nil receiver returns a safe no-op monitor.
func (m *MetricsMonitor) CommandMonitor() *event.CommandMonitor {
	if m == nil {
		return &event.CommandMonitor{}
	}
	return &event.CommandMonitor{
		Started:   m.onCommandStarted,
		Succeeded: m.onCommandSucceeded,
		Failed:    m.onCommandFailed,
	}
}

// PoolMonitor returns a MongoDB driver event.PoolMonitor wired to m.
// A nil receiver returns a safe no-op monitor.
func (m *MetricsMonitor) PoolMonitor() *event.PoolMonitor {
	if m == nil {
		return &event.PoolMonitor{}
	}
	return &event.PoolMonitor{
		Event: m.onPoolEvent,
	}
}

func normalizeCommandName(rawName string) string {
	name := strings.TrimSpace(rawName)
	if name == "" {
		return unknownCommandName
	}
	if len(name) > maxCommandNameLen {
		return otherCommandBucket
	}
	for i := range len(name) {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
			continue
		}
		return otherCommandBucket
	}
	return name
}

func (m *MetricsMonitor) ensureCommandEntryLocked(name string) *commandEntry {
	if entry, ok := m.commands[name]; ok {
		return entry
	}
	if len(m.commands) >= m.maxTrackedCommands {
		name = otherCommandBucket
		if entry, ok := m.commands[name]; ok {
			return entry
		}
	}
	entry := &commandEntry{bucketCounts: make([]int64, len(m.bounds))}
	m.commands[name] = entry
	return entry
}

func (m *MetricsMonitor) commandEntry(rawName string) *commandEntry {
	name := normalizeCommandName(rawName)

	m.cmdMu.RLock()
	if entry, ok := m.commands[name]; ok {
		m.cmdMu.RUnlock()
		return entry
	}
	m.cmdMu.RUnlock()

	m.cmdMu.Lock()
	defer m.cmdMu.Unlock()
	return m.ensureCommandEntryLocked(name)
}

func (m *MetricsMonitor) onCommandStarted(_ context.Context, evt *event.CommandStartedEvent) {
	if evt == nil {
		return
	}
	m.commandEntry(evt.CommandName).recordStarted()
}

func (m *MetricsMonitor) onCommandSucceeded(_ context.Context, evt *event.CommandSucceededEvent) {
	if evt == nil {
		return
	}
	m.commandEntry(evt.CommandName).recordFinish(evt.Duration, m.bounds, false)
}

func (m *MetricsMonitor) onCommandFailed(_ context.Context, evt *event.CommandFailedEvent) {
	if evt == nil {
		return
	}
	m.commandEntry(evt.CommandName).recordFinish(evt.Duration, m.bounds, true)
}

func (m *MetricsMonitor) setConnStateLocked(key connKey, next connState) {
	prev, exists := m.poolConns[key]
	if prev == next {
		return
	}
	if !exists && next != connStateUnknown && len(m.poolConns) >= m.maxTrackedPoolConns {
		return
	}
	switch prev {
	case connStateAvailable:
		m.poolAvailable--
	case connStateInUse:
		m.poolInUse--
	}
	switch next {
	case connStateAvailable:
		m.poolConns[key] = connStateAvailable
		m.poolAvailable++
	case connStateInUse:
		m.poolConns[key] = connStateInUse
		m.poolInUse++
	default:
		delete(m.poolConns, key)
	}
}

func (m *MetricsMonitor) onPoolEvent(evt *event.PoolEvent) {
	if evt == nil {
		return
	}
	switch evt.Type {
	case event.ConnectionCreated:
		m.poolCreated.Add(1)
	case event.ConnectionReady:
		m.onConnReady(evt)
	case event.ConnectionCheckOutStarted:
		m.poolWaitCount.Add(1)
	case event.ConnectionCheckedOut:
		m.onConnCheckedOut(evt)
	case event.ConnectionCheckOutFailed:
		m.onConnCheckOutFailed(evt)
	case event.ConnectionCheckedIn:
		m.onConnCheckedIn(evt)
	case event.ConnectionClosed:
		m.onConnClosed(evt)
	case event.ConnectionPoolCleared:
		m.poolClearedTotal.Add(1)
	case event.ConnectionPoolClosed:
		m.onPoolClosed(evt)
	}
}

func (m *MetricsMonitor) onPoolClosed(evt *event.PoolEvent) {
	m.poolMu.Lock()
	for k := range m.poolConns {
		if k.address == evt.Address {
			m.setConnStateLocked(k, connStateUnknown)
		}
	}
	m.poolMu.Unlock()
}

func (m *MetricsMonitor) onConnReady(evt *event.PoolEvent) {
	m.poolMu.Lock()
	if evt.ConnectionID > 0 {
		m.setConnStateLocked(connKey{address: evt.Address, id: evt.ConnectionID}, connStateAvailable)
	} else {
		m.poolAvailable++
	}
	m.poolMu.Unlock()
}

func (m *MetricsMonitor) onConnCheckedOut(evt *event.PoolEvent) {
	if evt.Duration > 0 {
		m.poolWaitDurationNanos.Add(evt.Duration.Nanoseconds())
	}
	m.poolMu.Lock()
	if evt.ConnectionID > 0 {
		m.setConnStateLocked(connKey{address: evt.Address, id: evt.ConnectionID}, connStateInUse)
	} else {
		m.poolAvailable = max(m.poolAvailable-1, 0)
		m.poolInUse++
	}
	m.poolMu.Unlock()
}

func (m *MetricsMonitor) onConnCheckOutFailed(evt *event.PoolEvent) {
	m.poolCheckOutFailed.Add(1)
	if evt.Duration > 0 {
		m.poolWaitDurationNanos.Add(evt.Duration.Nanoseconds())
	}
}

func (m *MetricsMonitor) onConnCheckedIn(evt *event.PoolEvent) {
	m.poolMu.Lock()
	if evt.ConnectionID > 0 {
		m.setConnStateLocked(connKey{address: evt.Address, id: evt.ConnectionID}, connStateAvailable)
	} else {
		m.poolInUse = max(m.poolInUse-1, 0)
		m.poolAvailable++
	}
	m.poolMu.Unlock()
}

func (m *MetricsMonitor) onConnClosed(evt *event.PoolEvent) {
	m.poolClosed.Add(1)
	m.poolMu.Lock()
	if evt.ConnectionID > 0 {
		m.setConnStateLocked(connKey{address: evt.Address, id: evt.ConnectionID}, connStateUnknown)
	} else {
		m.poolAvailable = max(m.poolAvailable-1, 0)
	}
	m.poolMu.Unlock()
}

// Snapshot returns a deep-copied, immutable point-in-time view of all command and
// connection-pool metrics collected by m. A nil receiver returns an empty snapshot.
func (m *MetricsMonitor) Snapshot() MetricsSnapshot {
	if m == nil {
		return MetricsSnapshot{Commands: map[string]CommandMetrics{}}
	}
	m.cmdMu.RLock()
	cmds := make(map[string]CommandMetrics, len(m.commands))
	var totalStarted, totalSucceeded, totalFailed int64
	for name, entry := range m.commands {
		cm := entry.snapshot(m.bounds)
		cmds[name] = cm
		totalStarted += cm.Started
		totalSucceeded += cm.Succeeded
		totalFailed += cm.Failed
	}
	m.cmdMu.RUnlock()

	m.poolMu.Lock()
	inUse := m.poolInUse
	available := m.poolAvailable
	m.poolMu.Unlock()

	return MetricsSnapshot{
		Started:   totalStarted,
		Succeeded: totalSucceeded,
		Failed:    totalFailed,
		Commands:  cmds,
		Pool: PoolMetrics{
			InUse:             inUse,
			Available:         available,
			Created:           m.poolCreated.Load(),
			Closed:            m.poolClosed.Load(),
			WaitCount:         m.poolWaitCount.Load(),
			WaitDurationNanos: m.poolWaitDurationNanos.Load(),
			CheckOutFailed:    m.poolCheckOutFailed.Load(),
			PoolClearedTotal:  m.poolClearedTotal.Load(),
		},
	}
}
