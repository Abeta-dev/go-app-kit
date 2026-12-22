package lgtmclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProbeStackAllComponentsAndPaths(t *testing.T) {
	var mu sync.Mutex
	seenPaths := map[string]int{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenPaths[r.URL.Path]++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	c, err := New(
		Endpoints{
			Prometheus:    srv.URL + "/prom",
			Loki:          srv.URL + "/loki",
			Tempo:         srv.URL + "/tempo",
			Alertmanager:  srv.URL + "/am",
			Grafana:       srv.URL + "/grafana",
			OTelCollector: srv.URL + "/otel",
			Pyroscope:     srv.URL + "/pyro",
			NodeExporter:  srv.URL + "/node",
		},
		WithAllowPrivateNetworks(true),
		WithClock(func() time.Time { return now }),
		WithCacheTTL(5*time.Second),
	)
	require.NoError(t, err)

	health, err := c.ProbeStack(context.Background())
	require.NoError(t, err)
	require.True(t, health.AllHealthy)
	require.Equal(t, now, health.CheckedAt)
	require.Len(t, health.Components, 8)
	for _, comp := range health.Components {
		require.True(t, comp.Configured, comp.Name)
		require.True(t, comp.Healthy, comp.Name)
		require.Equal(t, http.StatusOK, comp.StatusCode, comp.Name)
		require.Empty(t, comp.Error, comp.Name)
		require.Equal(t, now, comp.CheckedAt, comp.Name)
	}

	expectedPaths := []string{
		"/prom/-/ready",
		"/loki/ready",
		"/tempo/ready",
		"/am/-/ready",
		"/grafana/api/health",
		"/otel/",
		"/pyro/ready",
		"/node/",
	}
	mu.Lock()
	for _, p := range expectedPaths {
		require.Equal(t, 1, seenPaths[p], "expected 1 hit on %s", p)
	}
	mu.Unlock()

	// Mutating returned slice must not poison cache.
	health.Components[0].Healthy = false

	// Within TTL: served from cache with zero additional upstream requests.
	cached, err := c.ProbeStack(context.Background())
	require.NoError(t, err)
	require.True(t, cached.Components[0].Healthy)
	mu.Lock()
	require.Equal(t, 1, seenPaths["/prom/-/ready"])
	mu.Unlock()

	// Advance clock past TTL: triggers fresh probe.
	now = now.Add(6 * time.Second)
	refreshed, err := c.ProbeStack(context.Background())
	require.NoError(t, err)
	require.Equal(t, now, refreshed.CheckedAt)
	mu.Lock()
	require.Equal(t, 2, seenPaths["/prom/-/ready"])
	mu.Unlock()
}

func TestProbeStackPartialDegradedRedirectUnreachableAndUncached(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/prom/-/ready":
			w.WriteHeader(http.StatusOK)
		case "/loki/ready":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("ingester not ready"))
		case "/tempo/ready":
			http.Redirect(w, r, "http://127.0.0.1/other", http.StatusFound)
		}
	}))
	defer srv.Close()

	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	c, err := New(
		Endpoints{
			Prometheus:   srv.URL + "/prom",
			Loki:         srv.URL + "/loki",
			Tempo:        srv.URL + "/tempo",
			Alertmanager: closedURL,
		},
		WithAllowPrivateNetworks(true),
		WithCacheTTL(0),
	)
	require.NoError(t, err)

	health, err := c.ProbeStack(context.Background())
	require.NoError(t, err)
	require.False(t, health.AllHealthy)

	byName := make(map[string]ComponentStatus, len(health.Components))
	for _, comp := range health.Components {
		byName[comp.Name] = comp
	}

	require.True(t, byName[ComponentPrometheus].Healthy)
	require.Equal(t, http.StatusOK, byName[ComponentPrometheus].StatusCode)

	require.False(t, byName[ComponentLoki].Healthy)
	require.Equal(t, http.StatusServiceUnavailable, byName[ComponentLoki].StatusCode)
	require.Equal(t, "HTTP 503", byName[ComponentLoki].Error)

	require.False(t, byName[ComponentTempo].Healthy)
	require.Equal(t, http.StatusFound, byName[ComponentTempo].StatusCode)
	require.Equal(t, "redirect blocked", byName[ComponentTempo].Error)

	require.False(t, byName[ComponentAlertmanager].Healthy)
	require.Equal(t, "unreachable", byName[ComponentAlertmanager].Error)

	require.False(t, byName[ComponentGrafana].Configured)
	require.False(t, byName[ComponentGrafana].Healthy)

	// Zero configured endpoints => AllHealthy is false.
	emptyClient, err := New(Endpoints{}, WithCacheTTL(0))
	require.NoError(t, err)
	emptyHealth, err := emptyClient.ProbeStack(context.Background())
	require.NoError(t, err)
	require.False(t, emptyHealth.AllHealthy)
}

func TestProbeStackConcurrentSingleflight(t *testing.T) {
	var hits atomic.Int64
	gate := make(chan struct{})
	firstEntered := make(chan struct{})
	var enterOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		enterOnce.Do(func() { close(firstEntered) })
		<-gate
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c, err := New(
		Endpoints{Prometheus: srv.URL},
		WithAllowPrivateNetworks(true),
		WithCacheTTL(5*time.Second),
	)
	require.NoError(t, err)

	const workers = 16
	results := make([]StackHealth, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = c.ProbeStack(context.Background())
		}(i)
	}

	<-firstEntered
	time.Sleep(25 * time.Millisecond)
	close(gate)
	wg.Wait()

	require.Equal(t, int64(1), hits.Load())
	for i := range workers {
		require.NoError(t, errs[i])
		require.True(t, results[i].AllHealthy)
	}
}

func TestProbeStackLeaderCancelAndWaiterCancel(t *testing.T) {
	var hits atomic.Int64
	firstStarted := make(chan struct{})
	var startOnce sync.Once
	releaseSecond := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			startOnce.Do(func() { close(firstStarted) })
			<-r.Context().Done()
			return
		}
		<-releaseSecond
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c, err := New(
		Endpoints{Prometheus: srv.URL},
		WithAllowPrivateNetworks(true),
		WithCacheTTL(5*time.Second),
	)
	require.NoError(t, err)

	// Upfront canceled context fails fast.
	preCanceled, cancelPre := context.WithCancel(context.Background())
	cancelPre()
	_, err = c.ProbeStack(preCanceled)
	require.ErrorIs(t, err, context.Canceled)

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	waiterCancelCtx, cancelWaiter := context.WithCancel(context.Background())

	leaderDone := make(chan error, 1)
	go func() {
		_, pErr := c.ProbeStack(leaderCtx)
		leaderDone <- pErr
	}()

	<-firstStarted

	// One waiter cancels while in flight.
	waiterCancelDone := make(chan error, 1)
	go func() {
		_, pErr := c.ProbeStack(waiterCancelCtx)
		waiterCancelDone <- pErr
	}()

	// One healthy waiter stays alive and recovers when leader cancels.
	healthyDone := make(chan StackHealth, 1)
	healthyErr := make(chan error, 1)
	go func() {
		h, pErr := c.ProbeStack(context.Background())
		healthyDone <- h
		healthyErr <- pErr
	}()

	time.Sleep(25 * time.Millisecond)
	cancelWaiter()
	require.ErrorIs(t, <-waiterCancelDone, context.Canceled)

	cancelLeader()
	require.ErrorIs(t, <-leaderDone, context.Canceled)

	close(releaseSecond)
	require.NoError(t, <-healthyErr)
	require.True(t, (<-healthyDone).AllHealthy)
	require.Equal(t, int64(2), hits.Load())
}

func TestProbeComponentInvalidMethodBranch(t *testing.T) {
	c, err := New(
		Endpoints{Prometheus: "http://127.0.0.1:9090"},
		WithAllowPrivateNetworks(true),
		WithCacheTTL(0),
	)
	require.NoError(t, err)
	c.httpMethod = "INVALID\nMETHOD"

	health, err := c.ProbeStack(context.Background())
	require.NoError(t, err)
	require.False(t, health.AllHealthy)
	require.Equal(t, "invalid request", health.Components[0].Error)
}

func TestProbeStackLeaderPanicAllowsWaiterRecoveryAndForwardsHeaders(t *testing.T) {
	var seenAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Leader goroutine panics on the 3rd clock call (probeAll CheckedAt after probeComponent
	// finishes its 2 clock reads); runProbeInflight's defer marks leaderCanceled so the waiter
	// retries cleanly and succeeds while forwarding WithHeaders.
	var calls atomic.Int32
	panicStarted := make(chan struct{})
	releasePanic := make(chan struct{})
	c, err := New(
		Endpoints{Prometheus: srv.URL},
		WithAllowPrivateNetworks(true),
		WithCacheTTL(5*time.Second),
		WithHeaders(http.Header{"Authorization": {"Bearer probe-secret-xyz"}}),
		WithClock(func() time.Time {
			if calls.Add(1) == 3 {
				close(panicStarted)
				<-releasePanic
				panic("simulated clock panic")
			}
			return time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
		}),
	)
	require.NoError(t, err)

	leaderPanicked := make(chan any, 1)
	go func() {
		defer func() { leaderPanicked <- recover() }()
		_, _ = c.ProbeStack(context.Background())
	}()

	<-panicStarted

	waiterRes := make(chan StackHealth, 1)
	waiterErr := make(chan error, 1)
	go func() {
		h, pErr := c.ProbeStack(context.Background())
		waiterRes <- h
		waiterErr <- pErr
	}()

	time.Sleep(20 * time.Millisecond)
	close(releasePanic)
	require.Equal(t, "simulated clock panic", <-leaderPanicked)
	require.NoError(t, <-waiterErr)
	require.True(t, (<-waiterRes).AllHealthy)
	require.Equal(t, "Bearer probe-secret-xyz", seenAuth.Load())
}
