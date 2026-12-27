// Package scheduler provides a distributed, lease-fenced periodic job runner
// for recurring billing cycles, GST aging snapshots, and PostgreSQL partition maintenance.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
	"sync"
	"time"
)

const defaultReleaseTimeout = 5 * time.Second

var (
	// ErrInvalidJobName is returned when a job name is empty or unregistered.
	ErrInvalidJobName = errors.New("scheduler: invalid or unknown job name")
	// ErrNilJobFunc is returned when a job configuration has a nil execution function.
	ErrNilJobFunc = errors.New("scheduler: job function must not be nil")
	// ErrInvalidInterval is returned when a job configuration has a non-positive execution interval.
	ErrInvalidInterval = errors.New("scheduler: job interval must be positive")
	// ErrInvalidLeaseTTL is returned when a lease TTL is non-positive.
	ErrInvalidLeaseTTL = errors.New("scheduler: lease TTL must be positive")
	// ErrDuplicateJob is returned when registering a job name that is already registered.
	ErrDuplicateJob = errors.New("scheduler: duplicate job name")
	// ErrNilLeaseStore is returned when NewScheduler is called with a nil LeaseStore.
	ErrNilLeaseStore = errors.New("scheduler: lease store must not be nil")
	// ErrEmptyNodeID is returned when a node ID is empty or whitespace-only.
	ErrEmptyNodeID = errors.New("scheduler: node ID must not be empty")
)

// JobFunc is the callback signature executed by the scheduler when a node holds the job lease.
type JobFunc func(ctx context.Context) error

// JobConfig defines the schedule, distributed lease duration, and callback for a periodic job.
type JobConfig struct {
	Name       string
	Interval   time.Duration
	LeaseTTL   time.Duration
	RunOnStart bool
	Fn         JobFunc
}

// LeaseStore coordinates distributed mutual exclusion across multiple service replicas.
type LeaseStore interface {
	TryAcquire(ctx context.Context, jobName, nodeID string, now time.Time, ttl time.Duration) (bool, error)
	Release(ctx context.Context, jobName, nodeID string) error
}

// ServerClockLeaseStore is an optional capability interface for LeaseStore
// backends shared by several nodes that can judge lease expiry with their own
// (database server) clock. When UsesServerClock reports true, Scheduler passes
// a zero now to TryAcquire so the store uses that clock instead of the calling
// node's. Otherwise a node whose clock runs ahead sees a live lease as expired,
// takes it over and runs the job a second time.
type ServerClockLeaseStore interface {
	UsesServerClock() bool
}

// LeaseRenewer is an optional capability interface implemented by LeaseStore backends
// that support periodically extending an active lease while a long-running job executes.
// If Renew returns (false, nil), Scheduler cancels the running job's context to prevent split-brain.
type LeaseRenewer interface {
	Renew(ctx context.Context, jobName, nodeID string, ttl time.Duration) (bool, error)
}

type leaseRecord struct {
	nodeID    string
	expiresAt time.Time
}

// MemoryLeaseStore is a thread-safe in-memory LeaseStore and LeaseRenewer tracking active lease
// holders and expiration timestamps for single-node deployments and deterministic unit testing.
type MemoryLeaseStore struct {
	mu     sync.Mutex
	leases map[string]leaseRecord
	now    func() time.Time
}

var (
	_ LeaseStore   = (*MemoryLeaseStore)(nil)
	_ LeaseRenewer = (*MemoryLeaseStore)(nil)
)

// MemoryLeaseOption configures a MemoryLeaseStore instance.
type MemoryLeaseOption func(*MemoryLeaseStore)

// WithMemoryLeaseClock configures a deterministic clock source for MemoryLeaseStore lease expiry checks.
func WithMemoryLeaseClock(nowFn func() time.Time) MemoryLeaseOption {
	return func(m *MemoryLeaseStore) {
		if nowFn != nil {
			m.now = nowFn
		}
	}
}

// NewMemoryLeaseStore creates an initialized MemoryLeaseStore.
func NewMemoryLeaseStore(opts ...MemoryLeaseOption) *MemoryLeaseStore {
	m := &MemoryLeaseStore{
		leases: make(map[string]leaseRecord),
		now:    time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

func validateLeaseRequest(ctx context.Context, jobName, nodeID string) (name, holder string, err error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	name = strings.TrimSpace(jobName)
	if name == "" {
		return "", "", ErrInvalidJobName
	}
	holder = strings.TrimSpace(nodeID)
	if holder == "" {
		return "", "", ErrEmptyNodeID
	}
	return name, holder, nil
}

func validateLeaseTTLRequest(ctx context.Context, jobName, nodeID string, ttl time.Duration) (name, holder string, err error) {
	name, holder, err = validateLeaseRequest(ctx, jobName, nodeID)
	if err != nil {
		return "", "", err
	}
	if ttl <= 0 {
		return "", "", ErrInvalidLeaseTTL
	}
	return name, holder, nil
}

// TryAcquire attempts to acquire or renew the named job lease for nodeID until now.Add(ttl).
// If another node currently holds an unexpired lease, TryAcquire returns (false, nil).
func (m *MemoryLeaseStore) TryAcquire(ctx context.Context, jobName, nodeID string, now time.Time, ttl time.Duration) (bool, error) {
	name, holder, err := validateLeaseTTLRequest(ctx, jobName, nodeID, ttl)
	if err != nil {
		return false, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rec, exists := m.leases[name]
	if exists && now.Before(rec.expiresAt) && rec.nodeID != holder {
		return false, nil
	}

	m.leases[name] = leaseRecord{
		nodeID:    holder,
		expiresAt: now.Add(ttl),
	}
	return true, nil
}

// Renew extends an active, unexpired lease currently held by nodeID by ttl from the current time.
// Returns (false, nil) if the lease no longer exists, has already expired, or is owned by another node.
func (m *MemoryLeaseStore) Renew(ctx context.Context, jobName, nodeID string, ttl time.Duration) (bool, error) {
	name, holder, err := validateLeaseTTLRequest(ctx, jobName, nodeID, ttl)
	if err != nil {
		return false, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	rec, exists := m.leases[name]
	if !exists || rec.nodeID != holder || !now.Before(rec.expiresAt) {
		return false, nil
	}

	rec.expiresAt = now.Add(ttl)
	m.leases[name] = rec
	return true, nil
}

// Release relinquishes the named job lease if it is currently held by nodeID.
func (m *MemoryLeaseStore) Release(ctx context.Context, jobName, nodeID string) error {
	name, holder, err := validateLeaseRequest(ctx, jobName, nodeID)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if rec, exists := m.leases[name]; exists && rec.nodeID == holder {
		delete(m.leases, name)
	}
	return nil
}

// Option configures a Scheduler instance.
type Option func(*Scheduler)

// WithClock sets a custom clock function for lease acquisition timestamps.
func WithClock(nowFunc func() time.Time) Option {
	return func(s *Scheduler) {
		if nowFunc != nil {
			s.now = nowFunc
		}
	}
}

// WithErrorHandler registers a callback invoked whenever lease acquisition, renewal,
// release, or job execution fails or panics.
func WithErrorHandler(fn func(jobName string, err error)) Option {
	return func(s *Scheduler) {
		if fn != nil {
			s.errorHandler = fn
		}
	}
}

// WithJitter configures a random stagger in [0, maxJitter] applied before startup
// execution and between periodic ticks to prevent multi-replica thundering herds.
// A non-positive maxJitter disables jitter (default).
func WithJitter(maxJitter time.Duration) Option {
	return func(s *Scheduler) {
		if maxJitter > 0 {
			s.maxJitter = maxJitter
		}
	}
}

// WithRandInt64N injects a deterministic random integer generator returning values in [0, n)
// for testing jitter calculations without nondeterministic sleeps.
func WithRandInt64N(fn func(n int64) int64) Option {
	return func(s *Scheduler) {
		if fn != nil {
			s.randInt64N = fn
		}
	}
}

// WithReleaseOnComplete controls whether Scheduler releases the job lease via LeaseStore.Release
// immediately after a job run finishes (default: false, preserving TTL-based frequency fencing).
func WithReleaseOnComplete(release bool) Option {
	return func(s *Scheduler) {
		s.releaseOnComplete = release
	}
}

// WithLeaseRenewInterval overrides the periodic background lease renewal interval when
// the configured LeaseStore implements LeaseRenewer (default: job.LeaseTTL / 3).
func WithLeaseRenewInterval(interval time.Duration) Option {
	return func(s *Scheduler) {
		if interval > 0 {
			s.leaseRenewInterval = interval
		}
	}
}

// Scheduler orchestrates periodic lease-fenced jobs with panic recovery,
// optional multi-replica jitter, background lease renewal, and graceful shutdown.
type Scheduler struct {
	mu                 sync.RWMutex
	store              LeaseStore
	nodeID             string
	jobs               map[string]JobConfig
	order              []string
	now                func() time.Time
	errorHandler       func(jobName string, err error)
	maxJitter          time.Duration
	randInt64N         func(n int64) int64
	releaseOnComplete  bool
	leaseRenewInterval time.Duration
}

// NewScheduler constructs a new Scheduler backed by the given LeaseStore and node identifier.
func NewScheduler(store LeaseStore, nodeID string, opts ...Option) (*Scheduler, error) {
	if store == nil {
		return nil, ErrNilLeaseStore
	}
	trimmedNode := strings.TrimSpace(nodeID)
	if trimmedNode == "" {
		return nil, ErrEmptyNodeID
	}

	sched := &Scheduler{
		store:      store,
		nodeID:     trimmedNode,
		jobs:       make(map[string]JobConfig),
		now:        time.Now,
		randInt64N: rand.Int64N,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(sched)
		}
	}
	return sched, nil
}

// Register validates and registers a periodic job configuration.
func (s *Scheduler) Register(cfg JobConfig) error {
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		return ErrInvalidJobName
	}
	if cfg.Interval <= 0 {
		return ErrInvalidInterval
	}
	if cfg.LeaseTTL <= 0 {
		return ErrInvalidLeaseTTL
	}
	if cfg.Fn == nil {
		return ErrNilJobFunc
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.jobs[name]; exists {
		return ErrDuplicateJob
	}
	cfg.Name = name
	s.jobs[name] = cfg
	s.order = append(s.order, name)
	return nil
}

func (s *Scheduler) renewIntervalFor(leaseTTL time.Duration) time.Duration {
	if s.leaseRenewInterval > 0 {
		return s.leaseRenewInterval
	}
	interval := leaseTTL / 3
	if interval <= 0 {
		return leaseTTL
	}
	return interval
}

func (s *Scheduler) runLeaseRenewalLoop(
	renewCtx context.Context,
	cancelJob context.CancelFunc,
	watchdog *time.Timer,
	renewer LeaseRenewer,
	cfg JobConfig,
	interval time.Duration,
	leaseDeadline time.Time,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-renewCtx.Done():
			return
		case <-ticker.C:
			renewStarted := s.now().UTC()
			rem := leaseDeadline.Sub(renewStarted)
			if rem <= 0 {
				cancelJob()
				return
			}
			callCtx, cancelCall := context.WithDeadline(renewCtx, time.Now().Add(rem))
			renewed, err := renewer.Renew(callCtx, cfg.Name, s.nodeID, cfg.LeaseTTL)
			cancelCall()
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					s.reportError(cfg.Name, err)
				}
				if !s.now().UTC().Before(leaseDeadline) {
					cancelJob()
					return
				}
				continue
			}
			if !renewed {
				cancelJob()
				return
			}
			leaseDeadline = renewStarted.Add(cfg.LeaseTTL)
			nextRem := leaseDeadline.Sub(s.now().UTC())
			if nextRem <= 0 {
				cancelJob()
				return
			}
			watchdog.Reset(nextRem)
		}
	}
}

func (s *Scheduler) startLeaseRenewal(ctx context.Context, cfg JobConfig, acquiredAt time.Time) (jobCtx context.Context, stop func()) {
	jobCtx, cancelJob := context.WithCancel(ctx)
	leaseDeadline := acquiredAt.Add(cfg.LeaseTTL)
	remaining := leaseDeadline.Sub(s.now().UTC())
	if remaining <= 0 {
		cancelJob()
		return jobCtx, cancelJob
	}

	watchdog := time.AfterFunc(remaining, cancelJob)

	renewer, ok := s.store.(LeaseRenewer)
	if !ok {
		return jobCtx, func() {
			watchdog.Stop()
			cancelJob()
		}
	}

	interval := s.renewIntervalFor(cfg.LeaseTTL)
	renewCtx, cancelRenew := context.WithCancel(ctx)
	done := make(chan struct{})

	go func() {
		defer close(done)
		s.runLeaseRenewalLoop(renewCtx, cancelJob, watchdog, renewer, cfg, interval, leaseDeadline)
	}()

	stop = func() {
		cancelRenew()
		<-done
		watchdog.Stop()
		cancelJob()
	}
	return jobCtx, stop
}

// RunOnce attempts to acquire the lease for jobName and, if acquired, executes the job
// with panic recovery, optional background lease renewal (when LeaseStore implements
// LeaseRenewer), and optional lease release upon completion (WithReleaseOnComplete).
// Returns (false, nil) when another replica holds the active lease.
func (s *Scheduler) RunOnce(ctx context.Context, jobName string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	name := strings.TrimSpace(jobName)
	s.mu.RLock()
	cfg, ok := s.jobs[name]
	s.mu.RUnlock()
	if !ok {
		return false, ErrInvalidJobName
	}

	acquiredAt := s.now().UTC()
	leaseNow := acquiredAt
	if sc, ok := s.store.(ServerClockLeaseStore); ok && sc.UsesServerClock() {
		leaseNow = time.Time{}
	}
	acquired, err := s.store.TryAcquire(ctx, cfg.Name, s.nodeID, leaseNow, cfg.LeaseTTL)
	if err != nil {
		s.reportError(cfg.Name, err)
		return false, err
	}
	if !acquired {
		return false, nil
	}

	jobCtx, stopRenewal := s.startLeaseRenewal(ctx, cfg, acquiredAt)
	execErr := executeJobSafe(jobCtx, cfg.Name, cfg.Fn)
	stopRenewal()

	if s.releaseOnComplete {
		relCtx, cancelRel := context.WithTimeout(context.WithoutCancel(ctx), defaultReleaseTimeout)
		relErr := s.store.Release(relCtx, cfg.Name, s.nodeID)
		cancelRel()
		if relErr != nil {
			s.reportError(cfg.Name, relErr)
		}
	}

	if execErr != nil {
		s.reportError(cfg.Name, execErr)
		return true, execErr
	}
	return true, nil
}

func (s *Scheduler) nextJitter() time.Duration {
	if s.maxJitter <= 0 {
		return 0
	}
	var v int64
	if int64(s.maxJitter) == math.MaxInt64 {
		v = s.randInt64N(math.MaxInt64)
	} else {
		v = s.randInt64N(int64(s.maxJitter) + 1)
	}
	if v <= 0 {
		return 0
	}
	d := time.Duration(v)
	if d > s.maxJitter {
		return s.maxJitter
	}
	return d
}

func addDurationCapped(a, b time.Duration) time.Duration {
	if b > 0 && a > time.Duration(math.MaxInt64)-b {
		return time.Duration(math.MaxInt64)
	}
	return a + b
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *Scheduler) runJobLoop(ctx context.Context, job JobConfig) {
	if s.maxJitter > 0 {
		if !sleepContext(ctx, s.nextJitter()) {
			return
		}
	}
	if job.RunOnStart {
		_, _ = s.RunOnce(ctx, job.Name)
	}

	if s.maxJitter <= 0 {
		ticker := time.NewTicker(job.Interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.RunOnce(ctx, job.Name)
			}
		}
	}

	for {
		if !sleepContext(ctx, addDurationCapped(job.Interval, s.nextJitter())) {
			return
		}
		_, _ = s.RunOnce(ctx, job.Name)
	}
}

// Start runs all registered jobs on their configured intervals (and immediately on startup
// when RunOnStart is true) until ctx is canceled, waiting for all in-flight jobs to complete.
func (s *Scheduler) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.RLock()
	configs := make([]JobConfig, 0, len(s.order))
	for _, name := range s.order {
		configs = append(configs, s.jobs[name])
	}
	s.mu.RUnlock()

	var wg sync.WaitGroup
	for _, cfg := range configs {
		wg.Add(1)
		go func(job JobConfig) {
			defer wg.Done()
			s.runJobLoop(ctx, job)
		}(cfg)
	}

	<-ctx.Done()
	wg.Wait()
	return ctx.Err()
}

func (s *Scheduler) reportError(jobName string, err error) {
	if s.errorHandler != nil {
		s.errorHandler(jobName, err)
	}
}

func executeJobSafe(ctx context.Context, jobName string, fn JobFunc) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("scheduler: job %q panicked: %v", jobName, r)
		}
	}()
	return fn(ctx)
}
