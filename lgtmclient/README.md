# `lgtmclient`

SSRF-hardened observability client for LGTM stacks (`Prometheus`, `Loki`, `Tempo`, `Alertmanager`, `Grafana`, `OTelCollector`, `Pyroscope`, and `NodeExporter`) with concurrent singleflight-cached stack health probing, bounded PromQL/LogQL/Alertmanager queries, and a `node_exporter` + Linux `/proc` host metrics reader built atop `github.com/abeta-dev/go-libs/urlguard` and the Go standard library.

---

## When to Use

- **Operational & Admin Observability Dashboards**: Concurrently probe all configured LGTM components via `ProbeStack(ctx)` with canonical readiness/health paths (`/-/ready`, `/ready`, `/api/health`, `/`), bounded response draining, and short-TTL singleflight caching (`WithCacheTTL`, default `5s`) so dashboard bursts never stampede Prometheus or Loki.
- **SSRF-Safe by Default with Explicit Internal-Network Opt-In & Auth Headers**: Validates every configured endpoint and outbound dial with `go-libs/urlguard` (blocking non-HTTP(S) schemes, embedded credentials, query/fragment/`ForceQuery` base URLs, `..` and percent-encoded path traversal `%00`/`%25`/`%2e`/`%2f`/`%5c`, private/loopback/metadata IPs, single-label hosts, and HTTP redirects). Use `WithHeaders` to attach validated RFC 9110 authentication or tenant headers (`Authorization`, `X-Scope-OrgID`) safely even under strict public-endpoint SSRF mode, or set `WithAllowPrivateNetworks(true)` when querying VPC, Docker, Kubernetes, or loopback LGTM stacks.
- **Bounded Stack Queries**: Execute Prometheus instant queries (`QueryPrometheusInstant`), Grafana Loki range log queries (`QueryLokiLogs`), and Alertmanager v2 active-alert reads (`ActiveAlerts`) with strict response byte caps (`WithMaxResponseBytes`, default `2 MiB`), `NaN`/`±Inf` float filtering, and credential/URL-redacted errors.
- **Portable Host Resource Telemetry**: Read host CPU, memory, and load-average statistics via `ReadHostStats(ctx)` by scraping `NodeExporter` Prometheus exposition text first and falling back cleanly to Linux procfs (`meminfo`, `loadavg`, `stat`) rooted at `WithProcRoot` (default `"/proc"`, injectable for deterministic unit tests on macOS and Linux).
- **Lightweight Leaf Footprint**: Depends only on `github.com/abeta-dev/go-libs/urlguard` and the Go standard library — zero `pgx`, zero `gin`, zero `go-fintech-india`, and zero sibling `go-app-kit` imports.

---

## Usage Example

```go
package main

import (
	"context"
	"fmt"
	"time"

	"github.com/abeta-dev/go-app-kit/lgtmclient"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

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
		lgtmclient.WithAllowPrivateNetworks(true),
		lgtmclient.WithTimeout(3*time.Second),
		lgtmclient.WithCacheTTL(5*time.Second),
		lgtmclient.WithMaxResponseBytes(2*1024*1024),
	)
	if err != nil {
		panic(err)
	}

	health, err := client.ProbeStack(ctx)
	if err != nil {
		panic(err)
	}
	fmt.Printf("allHealthy=%v components=%d\n", health.AllHealthy, len(health.Components))

	samples, err := client.QueryPrometheusInstant(ctx, `up`)
	if err == nil {
		fmt.Printf("prometheus samples=%d\n", len(samples))
	}

	logs, err := client.QueryLokiLogs(ctx, `{service="api"}`, 50, time.Hour)
	if err == nil {
		fmt.Printf("loki entries=%d\n", len(logs))
	}

	alerts, err := client.ActiveAlerts(ctx)
	if err == nil {
		fmt.Printf("active alerts=%d\n", len(alerts))
	}

	host, err := client.ReadHostStats(ctx)
	if err == nil {
		fmt.Printf("host source=%s cpu=%.2f%% mem=%.2f%%\n", host.Source, host.CPUUsagePercent, host.MemUsedPercent)
	}
}
```
