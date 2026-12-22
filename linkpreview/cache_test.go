package linkpreview

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubFetcherFunc func(ctx context.Context, rawURL string) (Preview, error)

func (fn stubFetcherFunc) Fetch(ctx context.Context, rawURL string) (Preview, error) {
	return fn(ctx, rawURL)
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestCachedFetcherOptionsAndGuards(t *testing.T) {
	// Pre-canceled context returns ctx.Err() without touching base fetcher.
	var calls atomic.Int32
	cf := NewCachedFetcher(
		stubFetcherFunc(func(ctx context.Context, rawURL string) (Preview, error) {
			calls.Add(1)
			return Preview{URL: rawURL}, nil
		}),
		nil,
		WithCacheMaxEntries(0),
		WithCacheMaxEntries(-5),
		WithPositiveTTL(-time.Second),
		WithNegativeTTL(-time.Second),
		WithCacheClock(nil),
	)
	if cf.maxEntries != DefaultCacheMaxEntries || cf.positiveTTL != DefaultPositiveTTL || cf.negativeTTL != DefaultNegativeTTL {
		t.Fatalf("invalid option values should keep defaults, got max=%d pos=%v neg=%v", cf.maxEntries, cf.positiveTTL, cf.negativeTTL)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cf.Fetch(canceledCtx, "https://example.com/a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("base fetcher must not be called on pre-canceled context")
	}

	// Nil base fetcher fails cleanly with ErrInvalidConfig.
	nilBase := NewCachedFetcher(nil)
	if _, err := nilBase.Fetch(context.Background(), "https://example.com/a"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil base fetcher, got %v", err)
	}
}

func TestCachedFetcherPositiveAndNegativeTTL(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)}
	var (
		calls   atomic.Int32
		failNow atomic.Bool
	)
	base := stubFetcherFunc(func(ctx context.Context, rawURL string) (Preview, error) {
		n := calls.Add(1)
		if failNow.Load() {
			return Preview{}, fmt.Errorf("%w: status 503", ErrHTTPStatus)
		}
		return Preview{URL: rawURL, Title: fmt.Sprintf("Title-%d", n)}, nil
	})

	cf := NewCachedFetcher(
		base,
		WithCacheClock(clk.Now),
		WithPositiveTTL(10*time.Minute),
		WithNegativeTTL(2*time.Minute),
	)

	// 1. Positive fetch & cache hit (including whitespace-trimmed key coalescing).
	p1, err := cf.Fetch(context.Background(), "https://example.com/ok")
	if err != nil || p1.Title != "Title-1" {
		t.Fatalf("first fetch: preview=%+v err=%v", p1, err)
	}
	clk.Advance(9 * time.Minute)
	p2, err := cf.Fetch(context.Background(), "  https://example.com/ok  ")
	if err != nil || p2.Title != "Title-1" || calls.Load() != 1 {
		t.Fatalf("expected positive cache hit, got preview=%+v err=%v calls=%d", p2, err, calls.Load())
	}

	// 2. Positive expiry triggers re-fetch.
	clk.Advance(2 * time.Minute)
	p3, err := cf.Fetch(context.Background(), "https://example.com/ok")
	if err != nil || p3.Title != "Title-2" || calls.Load() != 2 {
		t.Fatalf("expected re-fetch after positive TTL expiry, got preview=%+v err=%v calls=%d", p3, err, calls.Load())
	}

	// 3. Negative caching for shorter TTL, then recovery after expiry.
	failNow.Store(true)
	if _, err := cf.Fetch(context.Background(), "https://example.com/flaky"); !errors.Is(err, ErrHTTPStatus) {
		t.Fatalf("expected ErrHTTPStatus, got %v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 calls, got %d", calls.Load())
	}
	clk.Advance(1 * time.Minute)
	if _, err := cf.Fetch(context.Background(), "https://example.com/flaky"); !errors.Is(err, ErrHTTPStatus) {
		t.Fatalf("expected cached ErrHTTPStatus, got %v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected negative cache hit (3 calls), got %d", calls.Load())
	}

	// Advance past negative TTL and allow base to succeed.
	failNow.Store(false)
	clk.Advance(2 * time.Minute)
	pRecovered, err := cf.Fetch(context.Background(), "https://example.com/flaky")
	if err != nil || pRecovered.Title != "Title-4" || calls.Load() != 4 {
		t.Fatalf("expected recovery after negative TTL expiry, got preview=%+v err=%v calls=%d", pRecovered, err, calls.Load())
	}

	// 4. Zero TTL disables caching for that polarity.
	var noCacheCalls atomic.Int32
	noPos := NewCachedFetcher(
		stubFetcherFunc(func(ctx context.Context, rawURL string) (Preview, error) {
			n := noCacheCalls.Add(1)
			return Preview{URL: rawURL, Title: fmt.Sprintf("V%d", n)}, nil
		}),
		WithPositiveTTL(0),
		WithNegativeTTL(0),
	)
	if _, err := noPos.Fetch(context.Background(), "https://example.com/z"); err != nil {
		t.Fatalf("first zero-ttl fetch: %v", err)
	}
	if _, err := noPos.Fetch(context.Background(), "https://example.com/z"); err != nil {
		t.Fatalf("second zero-ttl fetch: %v", err)
	}
	if noCacheCalls.Load() != 2 {
		t.Fatalf("expected 2 calls when positive TTL is 0, got %d", noCacheCalls.Load())
	}
}

func TestCachedFetcherLRUEviction(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)}
	var calls atomic.Int32
	base := stubFetcherFunc(func(ctx context.Context, rawURL string) (Preview, error) {
		calls.Add(1)
		return Preview{URL: rawURL, Title: rawURL}, nil
	})

	cf := NewCachedFetcher(
		base,
		WithCacheMaxEntries(2),
		WithPositiveTTL(time.Hour),
		WithCacheClock(clk.Now),
	)

	// Insert A then B -> LRU order [B, A]
	_, _ = cf.Fetch(context.Background(), "https://example.com/a")
	_, _ = cf.Fetch(context.Background(), "https://example.com/b")
	if calls.Load() != 2 {
		t.Fatalf("expected 2 calls, got %d", calls.Load())
	}

	// Access A (cache hit) -> promotes A to MRU: [A, B]
	_, _ = cf.Fetch(context.Background(), "https://example.com/a")
	if calls.Load() != 2 {
		t.Fatalf("expected cache hit for A, got %d calls", calls.Load())
	}

	// Insert C -> evicts LRU (B): [C, A]
	_, _ = cf.Fetch(context.Background(), "https://example.com/c")
	if calls.Load() != 3 {
		t.Fatalf("expected 3 calls after C, got %d", calls.Load())
	}

	// A must still be cached; B must have been evicted.
	_, _ = cf.Fetch(context.Background(), "https://example.com/a")
	if calls.Load() != 3 {
		t.Fatalf("expected A to remain cached after LRU eviction, got %d calls", calls.Load())
	}
	_, _ = cf.Fetch(context.Background(), "https://example.com/b")
	if calls.Load() != 4 {
		t.Fatalf("expected B to be evicted and re-fetched, got %d calls", calls.Load())
	}
}

func waitForInflightWaiters(t *testing.T, cf *CachedFetcher, key string, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cf.mu.Lock()
		call := cf.inflight[key]
		got := 0
		if call != nil {
			got = call.waiters
		}
		cf.mu.Unlock()
		if got >= want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d inflight waiter(s) on %q", want, key)
}

func TestCachedFetcherSingleflightConcurrency(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	base := stubFetcherFunc(func(ctx context.Context, rawURL string) (Preview, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return Preview{URL: rawURL, Title: "Coalesced"}, nil
	})

	cf := NewCachedFetcher(base, WithPositiveTTL(time.Hour))

	const workers = 20
	var (
		wg      sync.WaitGroup
		results [workers]Preview
		errs    [workers]error
	)

	// Start leader first so all remaining goroutines reliably coalesce in-flight.
	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0], errs[0] = cf.Fetch(context.Background(), "https://example.com/hot")
	}()
	<-started

	for i := 1; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = cf.Fetch(context.Background(), "https://example.com/hot")
		}(i)
	}

	waitForInflightWaiters(t, cf, "https://example.com/hot", workers-1)
	close(release)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 outbound fetch across %d concurrent callers, got %d", workers, got)
	}
	for i := range workers {
		if errs[i] != nil || results[i].Title != "Coalesced" {
			t.Fatalf("worker %d got preview=%+v err=%v", i, results[i], errs[i])
		}
	}
}

func TestCachedFetcherWaiterCancelLeaderCancelAndPanic(t *testing.T) {
	// 1. Waiter cancels its own context while leader finishes and caches cleanly.
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	cf := NewCachedFetcher(stubFetcherFunc(func(ctx context.Context, rawURL string) (Preview, error) {
		calls.Add(1)
		close(started)
		<-release
		return Preview{URL: rawURL, Title: "LeaderDone"}, nil
	}))

	leaderDone := make(chan Preview, 1)
	go func() {
		p, err := cf.Fetch(context.Background(), "https://example.com/waiter-cancel")
		if err != nil {
			t.Errorf("leader failed: %v", err)
		}
		leaderDone <- p
	}()
	<-started

	waiterCtx, cancelWaiter := context.WithCancel(context.Background())
	waiterErr := make(chan error, 1)
	go func() {
		_, err := cf.Fetch(waiterCtx, "https://example.com/waiter-cancel")
		waiterErr <- err
	}()
	waitForInflightWaiters(t, cf, "https://example.com/waiter-cancel", 1)
	cancelWaiter()
	if err := <-waiterErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected waiter context.Canceled, got %v", err)
	}

	close(release)
	if p := <-leaderDone; p.Title != "LeaderDone" {
		t.Fatalf("expected leader preview LeaderDone, got %+v", p)
	}
	// Subsequent fetch must hit positive cache.
	if p, err := cf.Fetch(context.Background(), "https://example.com/waiter-cancel"); err != nil || p.Title != "LeaderDone" || calls.Load() != 1 {
		t.Fatalf("expected cached hit after leader completion, got preview=%+v err=%v calls=%d", p, err, calls.Load())
	}

	// 2. Leader cancels while healthy waiter is waiting -> leader error is NOT negatively cached,
	//    and healthy waiter automatically retries as the new leader and succeeds.
	leaderEntered := make(chan struct{})
	var retryCalls atomic.Int32
	cfRetry := NewCachedFetcher(stubFetcherFunc(func(ctx context.Context, rawURL string) (Preview, error) {
		if retryCalls.Add(1) == 1 {
			close(leaderEntered)
			<-ctx.Done()
			return Preview{}, ctx.Err()
		}
		return Preview{URL: rawURL, Title: "WaiterRecovered"}, nil
	}), WithNegativeTTL(time.Hour))

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderErrCh := make(chan error, 1)
	go func() {
		_, err := cfRetry.Fetch(leaderCtx, "https://example.com/leader-cancel")
		leaderErrCh <- err
	}()
	<-leaderEntered

	waiterResCh := make(chan Preview, 1)
	waiterErrCh := make(chan error, 1)
	go func() {
		p, err := cfRetry.Fetch(context.Background(), "https://example.com/leader-cancel")
		if err != nil {
			waiterErrCh <- err
			return
		}
		waiterResCh <- p
	}()
	waitForInflightWaiters(t, cfRetry, "https://example.com/leader-cancel", 1)
	cancelLeader()

	if err := <-leaderErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected leader context.Canceled, got %v", err)
	}
	select {
	case err := <-waiterErrCh:
		t.Fatalf("healthy waiter should have recovered after leader cancel, got %v", err)
	case p := <-waiterResCh:
		if p.Title != "WaiterRecovered" {
			t.Fatalf("expected WaiterRecovered, got %+v", p)
		}
	}
	if retryCalls.Load() != 2 {
		t.Fatalf("expected 2 total calls (canceled leader + recovered waiter), got %d", retryCalls.Load())
	}

	// 3. Panic in base fetcher unblocks waiters without deadlock and does not poison cache.
	panicEntered := make(chan struct{})
	panicTrigger := make(chan struct{})
	var panicCalls atomic.Int32
	cfPanic := NewCachedFetcher(stubFetcherFunc(func(ctx context.Context, rawURL string) (Preview, error) {
		if panicCalls.Add(1) == 1 {
			close(panicEntered)
			<-panicTrigger
			panic("boom")
		}
		return Preview{URL: rawURL, Title: "AfterPanic"}, nil
	}))

	leaderRecovered := make(chan any, 1)
	go func() {
		defer func() {
			leaderRecovered <- recover()
		}()
		_, _ = cfPanic.Fetch(context.Background(), "https://example.com/panic")
	}()
	<-panicEntered

	panicWaiterErr := make(chan error, 1)
	go func() {
		_, err := cfPanic.Fetch(context.Background(), "https://example.com/panic")
		panicWaiterErr <- err
	}()
	waitForInflightWaiters(t, cfPanic, "https://example.com/panic", 1)
	close(panicTrigger)

	if rec := <-leaderRecovered; rec != "boom" {
		t.Fatalf("expected leader panic 'boom', got %v", rec)
	}
	if err := <-panicWaiterErr; !errors.Is(err, errInflightAborted) {
		t.Fatalf("expected waiter errInflightAborted on leader panic, got %v", err)
	}
	if p, err := cfPanic.Fetch(context.Background(), "https://example.com/panic"); err != nil || p.Title != "AfterPanic" {
		t.Fatalf("expected clean fetch after panic recovery, got preview=%+v err=%v", p, err)
	}
}

func TestCachedFetcherKeyCanonicalizationOversizedBypassAndOverwrite(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)}
	var calls atomic.Int32
	cf := NewCachedFetcher(
		stubFetcherFunc(func(ctx context.Context, rawURL string) (Preview, error) {
			n := calls.Add(1)
			return Preview{URL: rawURL, Title: fmt.Sprintf("Fetch-%d", n)}, nil
		}),
		WithCacheClock(clk.Now),
		WithPositiveTTL(time.Hour),
		WithCacheMaxEntries(4),
	)

	// Case, trailing dot, default port (:443), and #fragment variants coalesce to ONE cache key.
	p1, err := cf.Fetch(context.Background(), "https://example.com/doc")
	if err != nil || p1.Title != "Fetch-1" {
		t.Fatalf("initial fetch: %+v err=%v", p1, err)
	}
	for _, variant := range []string{
		"HTTPS://EXAMPLE.COM.:443/doc#section-1",
		"https://example.com/doc#section-2",
		"  https://Example.Com/doc  ",
	} {
		p, err := cf.Fetch(context.Background(), variant)
		if err != nil || p.Title != "Fetch-1" || calls.Load() != 1 {
			t.Fatalf("variant %q should hit canonical cache entry, got %+v err=%v calls=%d", variant, p, err, calls.Load())
		}
	}

	// Non-default ports, IPv6, IPv4-mapped IPv6, non-HTTP schemes, and malformed URLs normalize cleanly.
	if got := normalizeCacheKey("http://example.com:8080/p#frag"); got != "http://example.com:8080/p" {
		t.Fatalf("unexpected non-default port key: %q", got)
	}
	if got := normalizeCacheKey("http://[2001:4860:4860::8888]:80/p"); got != "http://[2001:4860:4860::8888]/p" {
		t.Fatalf("unexpected IPv6 key: %q", got)
	}
	if got := normalizeCacheKey("http://[::ffff:93.184.216.34]/p"); got != "http://93.184.216.34/p" {
		t.Fatalf("unexpected IPv4-mapped IPv6 key: %q", got)
	}
	if got := normalizeCacheKey("ftp://example.com/file"); got != "ftp://example.com/file" {
		t.Fatalf("unexpected non-http key: %q", got)
	}
	if got := normalizeCacheKey("http://[::1"); got != "http://[::1" {
		t.Fatalf("unexpected malformed URL key: %q", got)
	}

	// Oversized keys (> maxCacheKeyBytes) bypass cache entirely to prevent OOM bombs.
	hugeURL := "https://example.com/" + strings.Repeat("x", maxCacheKeyBytes+100)
	beforeHuge := calls.Load()
	_, _ = cf.Fetch(context.Background(), hugeURL)
	_, _ = cf.Fetch(context.Background(), hugeURL)
	if calls.Load() != beforeHuge+2 {
		t.Fatalf("oversized key must bypass cache on every call, got %d new calls", calls.Load()-beforeHuge)
	}

	// Direct storeLocked overwrite updates existing entry in place without creating LRU orphans.
	cf.mu.Lock()
	cf.storeLocked("https://example.com/doc", Preview{Title: "Updated"}, nil, true)
	lruLen := cf.lru.Len()
	mapLen := len(cf.entries)
	cf.mu.Unlock()
	if lruLen != mapLen || lruLen != 1 {
		t.Fatalf("storeLocked overwrite must preserve lruLen == mapLen == 1, got lru=%d map=%d", lruLen, mapLen)
	}
}
