---
name: go-app-kit-lgtmclient
description: "Probe LGTM observability stack health, run bounded Prometheus/Loki/Alertmanager queries, and read host CPU/memory/load metrics from node_exporter or Linux procfs using github.com/abeta-dev/go-app-kit/lgtmclient atop go-libs/urlguard. Use when building SSRF-safe operational health dashboards, querying PromQL/LogQL/Alertmanager v2, or reading portable host resource metrics."
---

# `go-app-kit/lgtmclient` — SSRF-Hardened LGTM Stack Prober, Query Client & Host Metrics Reader Subskill

Use this lightweight leaf package (built atop `github.com/abeta-dev/go-libs/urlguard` and the Go standard library) to probe LGTM observability components concurrently, execute bounded PromQL/LogQL/Alertmanager queries, and read host metrics from `node_exporter` with deterministic Linux procfs fallback.

## 1. Core API (`New`, `Endpoints`, `Client`, `ProbeStack`, `QueryPrometheusInstant`, `QueryLokiLogs`, `ActiveAlerts`, `ReadHostStats`)

```go
import (
	"context"
	"time"

	"github.com/abeta-dev/go-app-kit/lgtmclient"
)

client, err := lgtmclient.New(
	lgtmclient.Endpoints{
		Prometheus:    "http://127.0.0.1:9090",
		Loki:          "http://127.0.0.1:3100",
		Tempo:         "http://127.0.0.1:3200",
		Alertmanager:  "http://127.0.0.1:9093",
		Grafana:       "http://127.0.0.1:3000",
		OTelCollector: "http://127.0.0.1:13133",
		Pyroscope:     "http://127.0.0.1:4040",
		NodeExporter:  "http://127.0.0.1:9100",
	},
	lgtmclient.WithAllowPrivateNetworks(true), // explicit opt-in for VPC/Docker/loopback LGTM stacks
	lgtmclient.WithTimeout(3*time.Second),
	lgtmclient.WithCacheTTL(5*time.Second),
	lgtmclient.WithMaxResponseBytes(2*1024*1024),
)

health, err := client.ProbeStack(ctx)
samples, err := client.QueryPrometheusInstant(ctx, `up`)
logs, err := client.QueryLokiLogs(ctx, `{service="api"}`, 100, time.Hour)
alerts, err := client.ActiveAlerts(ctx)
host, err := client.ReadHostStats(ctx)
```

## 2. Security, Caching & Reliability Invariants

- **SSRF-Safe by Default (`urlguard`) & Validated Auth Headers (`WithHeaders`)**: `New` validates every configured non-empty endpoint URL via `go-libs/urlguard` (`http`/`https` only, rejecting embedded userinfo credentials, base-URL query/`ForceQuery`/fragment strings, `..` and `%00`/`%25`/`%2e`/`%2f`/`%5c` path traversal, private/loopback/metadata IPs, and single-label hostnames) and pins outbound dials to `urlguard.SafeDialContext` with redirects blocked (`WithMaxRedirects(0)`) and ambient proxies disabled. Use `WithHeaders` to attach validated RFC 9110 headers (`Authorization`, `X-Scope-OrgID`, blocking CRLF/control chars and forbidden framing headers) with strict SSRF protection and secret-redacted error strings. Custom `WithHTTPClient` transports must be `nil` or `*http.Transport` unless `WithAllowPrivateNetworks(true)` is explicitly enabled.
- **Explicit Private-Network Opt-In**: `WithAllowPrivateNetworks(true)` enables `urlguard.WithAllowPrivateIPs()` and `urlguard.WithAllowSingleLabelHost(true)` for internal cluster/VPC/Docker/loopback LGTM stacks while continuing to reject invalid schemes, embedded credentials, base queries/fragments, and redirects.
- **Stampede-Free Concurrent Stack Probing**: `ProbeStack(ctx)` probes all configured components concurrently (`/-/ready`, `/ready`, `/api/health`, `/`) with bounded response draining (`<= 64 KiB`), short-TTL caching (`DefaultCacheTTL = 5s`, `0` disables caching), defensive `StackHealth` cloning, and context-cancelable singleflight coalescing (healthy waiters recover if a leader cancels).
- **Bounded Queries & Redacted Errors**: `QueryPrometheusInstant`, `QueryLokiLogs`, and `ActiveAlerts` bound response bodies to `WithMaxResponseBytes` (`2 MiB` default, `ErrResponseTooLarge`), filter non-finite `NaN`/`±Inf` PromQL values, clamp Loki limits (`DefaultLokiLimit = 100`, `MaxLokiLimit = 5000`), and redact raw upstream URLs/bodies/credentials from error strings.
- **Portable Host Metrics (`ReadHostStats`)**: Scrapes Prometheus text exposition metrics from `Endpoints.NodeExporter` (`/metrics`) first and falls back cleanly to kernel-confined `os.OpenRoot(procRoot)` reads of `meminfo`, `loadavg`, and `stat` (injectable via `WithProcRoot` for deterministic macOS/Linux unit tests), returning `ErrHostStatsUnavailable` when neither source yields usable metrics.
- **Isolation Invariant**: Lightweight leaf package (`go-libs/urlguard` + Go stdlib only; zero sibling `go-app-kit` imports, zero `pgx`/`gin`/`go-fintech-india`, `100.0%` statement coverage).
