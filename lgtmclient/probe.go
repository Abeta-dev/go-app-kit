package lgtmclient

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"
)

// ComponentStatus reports the live health probe status of one LGTM stack component.
type ComponentStatus struct {
	Name       string    `json:"name"`
	Configured bool      `json:"configured"`
	Healthy    bool      `json:"healthy"`
	StatusCode int       `json:"status_code,omitempty"`
	LatencyMs  float64   `json:"latency_ms,omitempty"`
	Error      string    `json:"error,omitempty"`
	CheckedAt  time.Time `json:"checked_at,omitzero"`
}

// StackHealth aggregates point-in-time health across all LGTM stack components.
// AllHealthy is true when at least one component is configured and every
// configured component reports Healthy == true.
type StackHealth struct {
	Components []ComponentStatus `json:"components"`
	AllHealthy bool              `json:"all_healthy"`
	CheckedAt  time.Time         `json:"checked_at,omitzero"`
}

type probeCall struct {
	done           chan struct{}
	result         StackHealth
	err            error
	leaderCanceled bool
}

type componentProbeSpec struct {
	name       string
	baseURL    string
	healthPath string
}

// ProbeStack concurrently checks all configured LGTM components using each
// component's canonical readiness/health path, bounded response draining, and
// short-TTL singleflight-safe caching to prevent dashboard stampedes.
func (c *Client) ProbeStack(ctx context.Context) (StackHealth, error) {
	if err := c.ready(ctx); err != nil {
		return StackHealth{}, err
	}
	if c.cacheTTL == 0 {
		return c.probeAll(ctx)
	}

	for {
		c.probeMu.Lock()
		if c.probeCacheValid && c.now().Before(c.probeCacheExpires) {
			cached := cloneStackHealth(c.probeCache)
			c.probeMu.Unlock()
			return cached, nil
		}
		if call := c.probeInflight; call != nil {
			c.probeMu.Unlock()
			select {
			case <-call.done:
				if call.leaderCanceled && ctx.Err() == nil {
					continue
				}
				return cloneStackHealth(call.result), call.err
			case <-ctx.Done():
				return StackHealth{}, ctx.Err()
			}
		}

		call := &probeCall{done: make(chan struct{})}
		c.probeInflight = call
		c.probeMu.Unlock()

		return c.runProbeInflight(ctx, call)
	}
}

func (c *Client) runProbeInflight(ctx context.Context, call *probeCall) (StackHealth, error) {
	completed := false
	defer func() {
		c.probeMu.Lock()
		c.probeInflight = nil
		if completed && !call.leaderCanceled && call.err == nil {
			c.probeCache = cloneStackHealth(call.result)
			c.probeCacheValid = true
			c.probeCacheExpires = c.now().Add(c.cacheTTL)
		} else if !completed {
			call.leaderCanceled = true
		}
		c.probeMu.Unlock()
		close(call.done)
	}()

	res, err := c.probeAll(ctx)
	call.result = res
	call.err = err
	call.leaderCanceled = err != nil && ctx.Err() != nil
	completed = true
	return cloneStackHealth(res), err
}

func (c *Client) probeAll(ctx context.Context) (StackHealth, error) {
	specs := c.probeSpecs()
	statuses := make([]ComponentStatus, len(specs))

	var wg sync.WaitGroup
	for i, spec := range specs {
		if spec.baseURL == "" {
			statuses[i] = ComponentStatus{Name: spec.name}
			continue
		}
		wg.Add(1)
		go func(idx int, s componentProbeSpec) {
			defer wg.Done()
			statuses[idx] = c.probeComponent(ctx, s)
		}(i, spec)
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return StackHealth{}, err
	}

	configuredCount := 0
	allHealthy := true
	for i := range statuses {
		if !statuses[i].Configured {
			continue
		}
		configuredCount++
		if !statuses[i].Healthy {
			allHealthy = false
		}
	}

	return StackHealth{
		Components: statuses,
		AllHealthy: configuredCount > 0 && allHealthy,
		CheckedAt:  c.now().UTC(),
	}, nil
}

func (c *Client) probeComponent(ctx context.Context, spec componentProbeSpec) ComponentStatus {
	probeCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	start := c.now()
	targetURL := spec.baseURL + spec.healthPath
	req, err := http.NewRequestWithContext(probeCtx, c.httpMethod, targetURL, http.NoBody)
	if err != nil {
		return ComponentStatus{
			Name:       spec.name,
			Configured: true,
			Error:      "invalid request",
			CheckedAt:  c.now().UTC(),
		}
	}
	c.applyHeaders(req)

	resp, err := c.httpClient.Do(req) //nolint:gosec // targetURL and dialer are validated by urlguard
	doneAt := c.now()
	elapsed := max(doneAt.Sub(start), 0)
	checkedAt := doneAt.UTC()
	latencyMs := round2(float64(elapsed.Microseconds()) / 1000.0)

	if err != nil {
		statusCode := 0
		if resp != nil {
			statusCode = resp.StatusCode
			if resp.Body != nil {
				drainBounded(resp.Body, c.errorDrainLimit())
				_ = resp.Body.Close()
			}
		}
		return ComponentStatus{
			Name:       spec.name,
			Configured: true,
			StatusCode: statusCode,
			LatencyMs:  latencyMs,
			Error:      classifyProbeErr(ctx, err),
			CheckedAt:  checkedAt,
		}
	}
	defer func() { _ = resp.Body.Close() }()

	drainBounded(resp.Body, c.errorDrainLimit())

	healthy := resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices
	errMsg := ""
	if !healthy {
		errMsg = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return ComponentStatus{
		Name:       spec.name,
		Configured: true,
		Healthy:    healthy,
		StatusCode: resp.StatusCode,
		LatencyMs:  latencyMs,
		Error:      errMsg,
		CheckedAt:  checkedAt,
	}
}

func (c *Client) probeSpecs() []componentProbeSpec {
	return []componentProbeSpec{
		{ComponentPrometheus, c.endpoints.Prometheus, "/-/ready"},
		{ComponentLoki, c.endpoints.Loki, "/ready"},
		{ComponentTempo, c.endpoints.Tempo, "/ready"},
		{ComponentAlertmanager, c.endpoints.Alertmanager, "/-/ready"},
		{ComponentGrafana, c.endpoints.Grafana, "/api/health"},
		{ComponentOTelCollector, c.endpoints.OTelCollector, "/"},
		{ComponentPyroscope, c.endpoints.Pyroscope, "/ready"},
		{ComponentNodeExporter, c.endpoints.NodeExporter, "/"},
	}
}

func cloneStackHealth(h StackHealth) StackHealth {
	h.Components = slices.Clone(h.Components)
	return h
}
