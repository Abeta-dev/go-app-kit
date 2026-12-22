package lgtmclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadHostStatsFromNodeExporter(t *testing.T) {
	var body string
	var status int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/metrics", r.URL.Path)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	missingProc := filepath.Join(t.TempDir(), "does-not-exist")
	c, err := New(
		Endpoints{NodeExporter: srv.URL},
		WithAllowPrivateNetworks(true),
		WithProcRoot(missingProc),
	)
	require.NoError(t, err)

	t.Run("full prometheus text exposition format", func(t *testing.T) {
		status = http.StatusOK
		body = `
# HELP node_memory_MemTotal_bytes Memory information field MemTotal_bytes.
# TYPE node_memory_MemTotal_bytes gauge
node_memory_MemTotal_bytes 1000000 1700000000000
node_memory_MemAvailable_bytes 250000
node_load1 1.256
node_load5 0.901
node_load15 0.504
node_cpu_seconds_total{cpu="0",desc="foo}bar,mode=\"idle\"",other_mode="idle",mode="user"} 30 1700000000000
node_cpu_seconds_total{cpu="0",desc="esc\\",mode="system"} 10
node_cpu_seconds_total{cpu="0",mode="idle"} 55
node_cpu_seconds_total{cpu="0",mode="iowait"} 5
node_cpu_seconds_total{cpu="0",mode="broken" 99
node_load1 -5
node_load1 1.256
node_ignored_line_without_value
node_bad_float{foo="bar"} notanumber
{missing_name="1"} 5
`
		stats, err := c.ReadHostStats(context.Background())
		require.NoError(t, err)
		require.Equal(t, HostSourceNodeExporter, stats.Source)
		require.Equal(t, uint64(1000000), stats.MemTotalBytes)
		require.Equal(t, uint64(250000), stats.MemAvailableBytes)
		require.Equal(t, 75.0, stats.MemUsedPercent)
		require.Equal(t, 40.0, stats.CPUUsagePercent)
		require.Equal(t, 1.26, stats.LoadAvg1)
		require.Equal(t, 0.9, stats.LoadAvg5)
		require.Equal(t, 0.5, stats.LoadAvg15)
	})

	t.Run("memory fallback without MemAvailable", func(t *testing.T) {
		status = http.StatusOK
		body = `
node_memory_MemTotal_bytes 1000
node_memory_MemFree_bytes 100
node_memory_Buffers_bytes 50
node_memory_Cached_bytes 150
`
		stats, err := c.ReadHostStats(context.Background())
		require.NoError(t, err)
		require.Equal(t, uint64(300), stats.MemAvailableBytes)
		require.Equal(t, 70.0, stats.MemUsedPercent)
	})

	t.Run("falls back to procfs when node_exporter fails or lacks host metrics", func(t *testing.T) {
		procDir := writeProcFixtures(t,
			"MemTotal:       2000 kB\nMemAvailable:   500 kB\n",
			"2.50 1.75 1.25 1/120 42\n",
			"cpu  300 0 100 500 100 0 0 0\ncpu0 300 0 100 500 100 0 0 0\n",
		)
		fallbackClient, err := New(
			Endpoints{NodeExporter: srv.URL},
			WithAllowPrivateNetworks(true),
			WithProcRoot(procDir),
		)
		require.NoError(t, err)

		// HTTP 500 -> procfs fallback.
		status = http.StatusInternalServerError
		body = "error"
		stats, err := fallbackClient.ReadHostStats(context.Background())
		require.NoError(t, err)
		require.Equal(t, HostSourceProcFS, stats.Source)
		require.Equal(t, uint64(2000*1024), stats.MemTotalBytes)
		require.Equal(t, uint64(500*1024), stats.MemAvailableBytes)
		require.Equal(t, 75.0, stats.MemUsedPercent)
		require.Equal(t, 40.0, stats.CPUUsagePercent)
		require.Equal(t, 2.5, stats.LoadAvg1)
		require.Equal(t, 1.75, stats.LoadAvg5)
		require.Equal(t, 1.25, stats.LoadAvg15)

		// HTTP 200 with no recognized metrics -> procfs fallback.
		status = http.StatusOK
		body = "# only comments\ncustom_metric 1\n"
		stats, err = fallbackClient.ReadHostStats(context.Background())
		require.NoError(t, err)
		require.Equal(t, HostSourceProcFS, stats.Source)
	})

	t.Run("returns ErrHostStatsUnavailable wrapping node error when both fail", func(t *testing.T) {
		status = http.StatusServiceUnavailable
		body = "down"
		_, err := c.ReadHostStats(context.Background())
		require.ErrorIs(t, err, ErrHostStatsUnavailable)
		require.ErrorIs(t, err, ErrHTTPStatus)
	})

	t.Run("propagates context cancellation immediately", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := c.ReadHostStats(ctx)
		require.ErrorIs(t, err, context.Canceled)

		// Mid-request cancellation on NodeExporter must not fall back to procfs.
		procDir := writeProcFixtures(t, "MemTotal: 1000 kB\nMemAvailable: 500 kB\n", "", "")
		midCtx, cancelMid := context.WithCancel(context.Background())
		blockingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cancelMid()
			<-r.Context().Done()
		}))
		defer blockingSrv.Close()

		midClient, err := New(
			Endpoints{NodeExporter: blockingSrv.URL},
			WithAllowPrivateNetworks(true),
			WithProcRoot(procDir),
		)
		require.NoError(t, err)
		_, err = midClient.ReadHostStats(midCtx)
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestReadHostStatsProcFSBranches(t *testing.T) {
	t.Run("meminfo fallback without MemAvailable and skips malformed lines", func(t *testing.T) {
		procDir := writeProcFixtures(t,
			"short\nBadVal: notnum kB\nOverflow: 18446744073709551615 kB\nMemTotal: 1000 kB\nMemFree: 200 kB\nBuffers: 100 kB\nCached: 200 kB\n",
			"bad\n",
			"cpu0 1 2 3 4\ncpu 0 0 0 0\n",
		)
		c, err := New(Endpoints{}, WithProcRoot(procDir))
		require.NoError(t, err)

		stats, err := c.ReadHostStats(context.Background())
		require.NoError(t, err)
		require.Equal(t, HostSourceProcFS, stats.Source)
		require.Equal(t, uint64(1000*1024), stats.MemTotalBytes)
		require.Equal(t, uint64(500*1024), stats.MemAvailableBytes)
		require.Equal(t, 50.0, stats.MemUsedPercent)
	})

	t.Run("procfs with only loadavg or stat and invalid proc inputs", func(t *testing.T) {
		procDir := writeProcFixtures(t,
			"MemFree: 100 kB\n", // no MemTotal
			"notnum 1.0 2.0\n",
			"cpu 10 bad 20 30\n",
		)
		c, err := New(Endpoints{}, WithProcRoot(procDir))
		require.NoError(t, err)
		_, err = c.ReadHostStats(context.Background())
		require.ErrorIs(t, err, ErrHostStatsUnavailable)

		// Empty proc dir yields ErrHostStatsUnavailable.
		emptyClient, err := New(Endpoints{}, WithProcRoot(t.TempDir()))
		require.NoError(t, err)
		_, err = emptyClient.ReadHostStats(context.Background())
		require.ErrorIs(t, err, ErrHostStatsUnavailable)

		// Missing stat cpu line, overflow stat, negative loadavg, and parser helper edge cases.
		_, ok := parseProcStatCPU([]byte("intr 1 2 3 4 5\n"))
		require.False(t, ok)
		_, ok = parseProcStatCPU([]byte("cpu 18446744073709551615 10 0 100 0\n"))
		require.False(t, ok)
		_, _, _, ok = parseProcLoadavg([]byte("-0.5 0.4 0.3 1/50 9\n"))
		require.False(t, ok)
		_, _, _, ok = parsePromMetricLine("# comment")
		require.False(t, ok)
		_, _, _, ok = parsePromMetricLine("node_only_one_field")
		require.False(t, ok)
		_, _, _, ok = parsePromMetricLine(`{missing="1"} 5`)
		require.False(t, ok)
		_, _, _, ok = parsePromMetricLine(`node_x{a="unterminated`)
		require.False(t, ok)
		require.Equal(t, "", cpuModeLabel(`mode="unterminated`))
		require.Equal(t, "", cpuModeLabel(`mode=unquoted`))
		require.Equal(t, "", cpuModeLabel(`noequals`))
		require.Equal(t, "", cpuModeLabel(`other="x"`))
		require.Equal(t, "", cpuModeLabel(`other_mode=""`))
		require.Equal(t, "user", cpuModeLabel(`desc="a,mode=\"idle\"",mode="user"`))

		// Only loadavg present (MemTotalBytes == 0 branch in finalizeHostStats).
		loadOnlyDir := writeProcFixtures(t, "", "0.50 0.40 0.30 1/50 9\n", "")
		loadClient, err := New(Endpoints{}, WithProcRoot(loadOnlyDir))
		require.NoError(t, err)
		loadStats, err := loadClient.ReadHostStats(context.Background())
		require.NoError(t, err)
		require.Equal(t, uint64(0), loadStats.MemTotalBytes)
		require.Equal(t, 0.0, loadStats.MemUsedPercent)
		require.Equal(t, 0.5, loadStats.LoadAvg1)
	})
}

func writeProcFixtures(t *testing.T, meminfo, loadavg, stat string) string {
	t.Helper()
	dir := t.TempDir()
	if meminfo != "" {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "meminfo"), []byte(meminfo), 0o600))
	}
	if loadavg != "" {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "loadavg"), []byte(loadavg), 0o600))
	}
	if stat != "" {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o600))
	}
	return dir
}
