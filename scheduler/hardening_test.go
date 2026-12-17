package scheduler

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubRenewStore struct {
	mu         sync.Mutex
	acquireOK  bool
	renewFn    func(ctx context.Context, jobName, nodeID string, ttl time.Duration) (bool, error)
	releaseErr error
	releaseCnt atomic.Int32
	renewCalls atomic.Int32
}

func (s *stubRenewStore) TryAcquire(ctx context.Context, jobName, nodeID string, now time.Time, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acquireOK, nil
}

func (s *stubRenewStore) Release(ctx context.Context, jobName, nodeID string) error {
	s.releaseCnt.Add(1)
	return s.releaseErr
}

func (s *stubRenewStore) Renew(ctx context.Context, jobName, nodeID string, ttl time.Duration) (bool, error) {
	s.renewCalls.Add(1)
	if s.renewFn != nil {
		return s.renewFn(ctx, jobName, nodeID, ttl)
	}
	return true, nil
}

type nonRenewStore struct {
	releaseCnt atomic.Int32
}

func (n *nonRenewStore) TryAcquire(ctx context.Context, jobName, nodeID string, now time.Time, ttl time.Duration) (bool, error) {
	return true, nil
}

func (n *nonRenewStore) Release(ctx context.Context, jobName, nodeID string) error {
	n.releaseCnt.Add(1)
	return nil
}

func TestMemoryLeaseStore_Renew(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := NewMemoryLeaseStore(nil, WithMemoryLeaseClock(nil), WithMemoryLeaseClock(func() time.Time { return now }))

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.Renew(canceledCtx, "j1", "node-1", time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := store.Renew(ctx, " ", "node-1", time.Minute); !errors.Is(err, ErrInvalidJobName) {
		t.Fatalf("expected ErrInvalidJobName, got %v", err)
	}
	if _, err := store.Renew(ctx, "j1", " ", time.Minute); !errors.Is(err, ErrEmptyNodeID) {
		t.Fatalf("expected ErrEmptyNodeID, got %v", err)
	}
	if _, err := store.Renew(ctx, "j1", "node-1", 0); !errors.Is(err, ErrInvalidLeaseTTL) {
		t.Fatalf("expected ErrInvalidLeaseTTL, got %v", err)
	}

	// Missing lease returns (false, nil)
	ok, err := store.Renew(ctx, "j1", "node-1", time.Minute)
	if err != nil || ok {
		t.Fatalf("expected (false, nil) on missing lease, got (%v, %v)", ok, err)
	}

	// Acquire by node-1, renew fails for node-2, succeeds for node-1
	acquired, err := store.TryAcquire(ctx, "j1", "node-1", now, 10*time.Second)
	if err != nil || !acquired {
		t.Fatalf("TryAcquire failed: %v %v", acquired, err)
	}
	ok, err = store.Renew(ctx, "j1", "node-2", time.Minute)
	if err != nil || ok {
		t.Fatalf("expected (false, nil) for non-holder, got (%v, %v)", ok, err)
	}

	now = now.Add(5 * time.Second)
	ok, err = store.Renew(ctx, "j1", "node-1", 30*time.Second)
	if err != nil || !ok {
		t.Fatalf("expected (true, nil) for holder renew, got (%v, %v)", ok, err)
	}
	// Node 2 still fenced at original expiry + 5s because renewal extended TTL
	acq2, err := store.TryAcquire(ctx, "j1", "node-2", now.Add(20*time.Second), 10*time.Second)
	if err != nil || acq2 {
		t.Fatalf("expected node-2 fenced after renewal, got (%v, %v)", acq2, err)
	}

	// Expired lease must NEVER be resurrected by Renew
	now = now.Add(30 * time.Second) // exact expiry boundary
	ok, err = store.Renew(ctx, "j1", "node-1", 30*time.Second)
	if err != nil || ok {
		t.Fatalf("expected (false, nil) for expired lease at boundary, got (%v, %v)", ok, err)
	}
	now = now.Add(time.Minute) // well past expiry
	ok, err = store.Renew(ctx, "j1", "node-1", 30*time.Second)
	if err != nil || ok {
		t.Fatalf("expected (false, nil) for expired lease past boundary, got (%v, %v)", ok, err)
	}
}

func TestScheduler_LeaseRenewal_And_ReleaseOnComplete(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// 1. Successful periodic renewal + release on complete
	t.Run("renews periodically during long job and releases on complete", func(t *testing.T) {
		store := &stubRenewStore{acquireOK: true}
		sched, err := NewScheduler(
			store,
			"node-1",
			WithLeaseRenewInterval(5*time.Millisecond),
			WithReleaseOnComplete(true),
		)
		if err != nil {
			t.Fatalf("NewScheduler: %v", err)
		}
		if err := sched.Register(JobConfig{
			Name:     "long-job",
			Interval: time.Second,
			LeaseTTL: 30 * time.Millisecond,
			Fn: func(ctx context.Context) error {
				time.Sleep(25 * time.Millisecond)
				return nil
			},
		}); err != nil {
			t.Fatalf("Register: %v", err)
		}

		ran, err := sched.RunOnce(ctx, "long-job")
		if err != nil || !ran {
			t.Fatalf("RunOnce: ran=%v err=%v", ran, err)
		}
		if store.renewCalls.Load() < 2 {
			t.Fatalf("expected >= 2 background renewals, got %d", store.renewCalls.Load())
		}
		if store.releaseCnt.Load() != 1 {
			t.Fatalf("expected 1 release call, got %d", store.releaseCnt.Load())
		}
	})

	// 2. Lease lost during renewal cancels job context immediately; transient renew error reported; release error reported
	t.Run("lost lease cancels job context and reports renew/release errors", func(t *testing.T) {
		var mu sync.Mutex
		var errs []error
		var attempt atomic.Int32

		store := &stubRenewStore{
			acquireOK:  true,
			releaseErr: errors.New("release failed"),
			renewFn: func(ctx context.Context, jobName, nodeID string, ttl time.Duration) (bool, error) {
				n := attempt.Add(1)
				if n == 1 {
					return false, errors.New("transient renew blip")
				}
				return false, nil // lease stolen
			},
		}

		sched, err := NewScheduler(
			store,
			"node-1",
			WithLeaseRenewInterval(5*time.Millisecond),
			WithReleaseOnComplete(true),
			WithErrorHandler(func(jobName string, err error) {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}),
		)
		if err != nil {
			t.Fatalf("NewScheduler: %v", err)
		}
		if err := sched.Register(JobConfig{
			Name:     "cancel-on-lost-lease",
			Interval: time.Second,
			LeaseTTL: 30 * time.Millisecond,
			Fn: func(jobCtx context.Context) error {
				select {
				case <-jobCtx.Done():
					return jobCtx.Err()
				case <-time.After(500 * time.Millisecond):
					return errors.New("expected jobCtx cancellation on lost lease")
				}
			},
		}); err != nil {
			t.Fatalf("Register: %v", err)
		}

		ran, runErr := sched.RunOnce(ctx, "cancel-on-lost-lease")
		if !ran || !errors.Is(runErr, context.Canceled) {
			t.Fatalf("expected job to be canceled when lease lost, got ran=%v err=%v", ran, runErr)
		}
		mu.Lock()
		errCount := len(errs)
		mu.Unlock()
		if errCount < 3 {
			t.Fatalf("expected transient renew error + release error + job canceled error, got %d (%v)", errCount, errs)
		}
	})

	// 2b. Persistent renewal errors cancel job once leaseDeadline expires (prevents split-brain)
	t.Run("persistent renew errors cancel job once lease deadline passes", func(t *testing.T) {
		store := &stubRenewStore{
			acquireOK: true,
			renewFn: func(ctx context.Context, jobName, nodeID string, ttl time.Duration) (bool, error) {
				return false, errors.New("database unreachable")
			},
		}
		sched, err := NewScheduler(
			store,
			"node-split-guard",
			WithLeaseRenewInterval(5*time.Millisecond),
		)
		if err != nil {
			t.Fatalf("NewScheduler: %v", err)
		}
		if err := sched.Register(JobConfig{
			Name:     "cancel-on-persistent-renew-err",
			Interval: time.Second,
			LeaseTTL: 20 * time.Millisecond,
			Fn: func(jobCtx context.Context) error {
				select {
				case <-jobCtx.Done():
					return jobCtx.Err()
				case <-time.After(500 * time.Millisecond):
					return errors.New("expected jobCtx cancellation after lease deadline")
				}
			},
		}); err != nil {
			t.Fatalf("Register: %v", err)
		}

		ran, runErr := sched.RunOnce(ctx, "cancel-on-persistent-renew-err")
		if !ran || !errors.Is(runErr, context.Canceled) {
			t.Fatalf("expected context.Canceled after persistent renew errors past TTL, got ran=%v err=%v", ran, runErr)
		}
	})

	// 3. Tiny LeaseTTL (LeaseTTL / 3 == 0 fallback) + non-LeaseRenewer store
	t.Run("tiny LeaseTTL fallback and non-renewer store", func(t *testing.T) {
		store := &stubRenewStore{acquireOK: true}
		sched, _ := NewScheduler(store, "node-1")
		_ = sched.Register(JobConfig{
			Name:     "tiny-ttl",
			Interval: time.Second,
			LeaseTTL: 2 * time.Nanosecond,
			Fn:       func(context.Context) error { return nil },
		})
		if ran, err := sched.RunOnce(ctx, "tiny-ttl"); !ran || err != nil {
			t.Fatalf("RunOnce tiny-ttl: ran=%v err=%v", ran, err)
		}

		nr := &nonRenewStore{}
		schedNR, _ := NewScheduler(nr, "node-1", WithReleaseOnComplete(true))
		_ = schedNR.Register(JobConfig{
			Name:     "nr-job",
			Interval: time.Second,
			LeaseTTL: time.Second,
			Fn:       func(context.Context) error { return nil },
		})
		if ran, err := schedNR.RunOnce(ctx, "nr-job"); !ran || err != nil || nr.releaseCnt.Load() != 1 {
			t.Fatalf("nonRenewStore RunOnce failed: ran=%v err=%v rel=%d", ran, err, nr.releaseCnt.Load())
		}
	})
}

func TestScheduler_Jitter(t *testing.T) {
	t.Parallel()

	store := NewMemoryLeaseStore()

	// Verify nextJitter clamping & default PRNG & sleepContext helper
	defaultSched, err := NewScheduler(store, "node-default", WithJitter(10*time.Millisecond))
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	if d := defaultSched.nextJitter(); d < 0 || d > 10*time.Millisecond {
		t.Fatalf("unexpected default jitter: %v", d)
	}

	noJitterSched, _ := NewScheduler(store, "node-zero")
	if d := noJitterSched.nextJitter(); d != 0 {
		t.Fatalf("expected 0 jitter when disabled, got %v", d)
	}

	negSched, _ := NewScheduler(store, "node-neg", WithJitter(10*time.Millisecond), WithRandInt64N(func(int64) int64 { return -5 }))
	if d := negSched.nextJitter(); d != 0 {
		t.Fatalf("expected negative rand clamped to 0, got %v", d)
	}

	highSched, _ := NewScheduler(store, "node-high", WithJitter(10*time.Millisecond), WithRandInt64N(func(int64) int64 { return int64(50 * time.Millisecond) }))
	if d := highSched.nextJitter(); d != 10*time.Millisecond {
		t.Fatalf("expected high rand clamped to maxJitter, got %v", d)
	}

	if !sleepContext(context.Background(), 0) {
		t.Fatalf("expected sleepContext(0) true on active ctx")
	}

	// Deterministic jitter in Start (both running ticks and canceling during startup stagger)
	var runs atomic.Int32
	sched, err := NewScheduler(
		store,
		"node-jitter",
		WithJitter(5*time.Millisecond),
		WithRandInt64N(func(n int64) int64 { return int64(2 * time.Millisecond) }),
		WithReleaseOnComplete(true),
	)
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	if err := sched.Register(JobConfig{
		Name:       "jitter-job",
		Interval:   8 * time.Millisecond,
		LeaseTTL:   time.Second,
		RunOnStart: true,
		Fn: func(context.Context) error {
			runs.Add(1)
			return nil
		},
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Millisecond)
	defer cancel()
	if err := sched.Start(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if runs.Load() < 2 {
		t.Fatalf("expected >= 2 jittered runs, got %d", runs.Load())
	}

	// Cancel during initial startup jitter delay exits cleanly without executing job
	var canceledRuns atomic.Int32
	slowStartSched, _ := NewScheduler(
		store,
		"node-slow-start",
		WithJitter(500*time.Millisecond),
		WithRandInt64N(func(n int64) int64 { return int64(400 * time.Millisecond) }),
	)
	_ = slowStartSched.Register(JobConfig{
		Name:       "never-runs",
		Interval:   time.Second,
		LeaseTTL:   time.Second,
		RunOnStart: true,
		Fn: func(context.Context) error {
			canceledRuns.Add(1)
			return nil
		},
	})
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer shortCancel()
	if err := slowStartSched.Start(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if canceledRuns.Load() != 0 {
		t.Fatalf("expected 0 runs when canceled during startup stagger, got %d", canceledRuns.Load())
	}
}
