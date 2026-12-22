package lgtmclient

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

// HostStats holds host CPU, memory, and load-average metrics sourced from either
// Prometheus node_exporter or Linux procfs files.
type HostStats struct {
	CPUUsagePercent   float64 `json:"cpu_usage_percent"`
	MemTotalBytes     uint64  `json:"mem_total_bytes"`
	MemAvailableBytes uint64  `json:"mem_available_bytes"`
	MemUsedPercent    float64 `json:"mem_used_percent"`
	LoadAvg1          float64 `json:"load_avg_1"`
	LoadAvg5          float64 `json:"load_avg_5"`
	LoadAvg15         float64 `json:"load_avg_15"`
	Source            string  `json:"source"`
}

type nodeExporterAccum struct {
	stats      HostStats
	memFree    uint64
	memBuffers uint64
	memCached  uint64
	hasAvail   bool
	cpuIdle    float64
	cpuTotal   float64
	hasMetric  bool
}

var recognizedNodeMetricPrefixes = [][]byte{
	[]byte("node_memory_MemTotal_bytes"),
	[]byte("node_memory_MemAvailable_bytes"),
	[]byte("node_memory_MemFree_bytes"),
	[]byte("node_memory_Buffers_bytes"),
	[]byte("node_memory_Cached_bytes"),
	[]byte("node_load1"),
	[]byte("node_load5"),
	[]byte("node_load15"),
	[]byte("node_cpu_seconds_total"),
}

func hasRecognizedNodeMetricPrefix(line []byte) bool {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] == '#' {
		return false
	}
	for _, pfx := range recognizedNodeMetricPrefixes {
		if bytes.HasPrefix(trimmed, pfx) {
			return true
		}
	}
	return false
}

// ReadHostStats reads host CPU, memory, and load-average metrics. When
// Endpoints.NodeExporter is configured, it scrapes Prometheus text exposition
// metrics from /metrics first and falls back cleanly to the configured procfs
// directory (WithProcRoot, default "/proc") if scraping fails or yields no
// recognized host metrics.
func (c *Client) ReadHostStats(ctx context.Context) (HostStats, error) {
	if err := c.ready(ctx); err != nil {
		return HostStats{}, err
	}

	var nodeErr error
	if c.endpoints.NodeExporter != "" {
		stats, err := c.readNodeExporterStats(ctx)
		if err == nil {
			return stats, nil
		}
		if ctx.Err() != nil {
			return HostStats{}, ctx.Err()
		}
		nodeErr = err
	}

	stats, ok := c.readProcHostStats()
	if ok {
		return stats, nil
	}
	if nodeErr != nil {
		return HostStats{}, fmt.Errorf("%w: %w", ErrHostStatsUnavailable, nodeErr)
	}
	return HostStats{}, ErrHostStatsUnavailable
}

func (c *Client) readNodeExporterStats(ctx context.Context) (HostStats, error) {
	targetURL := c.endpoints.NodeExporter + "/metrics"
	body, err := c.doGET(ctx, ComponentNodeExporter, targetURL)
	if err != nil {
		return HostStats{}, err
	}
	stats, ok := parseNodeExporterMetrics(body)
	if !ok {
		return HostStats{}, fmt.Errorf("%w: no recognized node_exporter host metrics", ErrInvalidResponse)
	}
	return stats, nil
}

func parseNodeExporterMetrics(data []byte) (HostStats, bool) {
	var acc nodeExporterAccum
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		if !hasRecognizedNodeMetricPrefix(line) {
			continue
		}
		name, labels, val, ok := parsePromMetricLine(string(line))
		if !ok {
			continue
		}
		applyNodeExporterMetric(&acc, name, labels, val)
	}
	if !acc.hasMetric {
		return HostStats{}, false
	}
	if !acc.hasAvail && acc.stats.MemTotalBytes > 0 {
		acc.stats.MemAvailableBytes = satAddUint64(satAddUint64(acc.memFree, acc.memBuffers), acc.memCached)
	}
	if acc.cpuTotal > 0 {
		acc.stats.CPUUsagePercent = clampPercent((acc.cpuTotal - acc.cpuIdle) * 100.0 / acc.cpuTotal)
	}
	acc.stats.Source = HostSourceNodeExporter
	finalizeHostStats(&acc.stats)
	return acc.stats, true
}

func applyNodeExporterMetric(acc *nodeExporterAccum, name, labels string, val float64) {
	switch name {
	case "node_memory_MemTotal_bytes":
		acc.stats.MemTotalBytes = floatToUint64(val)
		acc.hasMetric = true
	case "node_memory_MemAvailable_bytes":
		acc.stats.MemAvailableBytes = floatToUint64(val)
		acc.hasAvail = true
		acc.hasMetric = true
	case "node_memory_MemFree_bytes":
		acc.memFree = floatToUint64(val)
		acc.hasMetric = true
	case "node_memory_Buffers_bytes":
		acc.memBuffers = floatToUint64(val)
		acc.hasMetric = true
	case "node_memory_Cached_bytes":
		acc.memCached = floatToUint64(val)
		acc.hasMetric = true
	case "node_load1":
		acc.stats.LoadAvg1 = round2(max(val, 0))
		acc.hasMetric = true
	case "node_load5":
		acc.stats.LoadAvg5 = round2(max(val, 0))
		acc.hasMetric = true
	case "node_load15":
		acc.stats.LoadAvg15 = round2(max(val, 0))
		acc.hasMetric = true
	case "node_cpu_seconds_total":
		if val >= 0 {
			acc.cpuTotal += val
			if mode := cpuModeLabel(labels); mode == "idle" || mode == "iowait" {
				acc.cpuIdle += val
			}
			acc.hasMetric = true
		}
	}
}

func parsePromMetricLine(raw string) (name, labels string, val float64, ok bool) {
	line := strings.TrimSpace(raw)
	if line == "" || line[0] == '#' {
		return "", "", 0, false
	}
	var rest string
	if openIdx := strings.IndexByte(line, '{'); openIdx >= 0 {
		closeIdx := findClosingBrace(line[openIdx+1:])
		if closeIdx < 0 {
			return "", "", 0, false
		}
		name = strings.TrimSpace(line[:openIdx])
		labels = line[openIdx+1 : openIdx+1+closeIdx]
		rest = strings.TrimSpace(line[openIdx+1+closeIdx+1:])
	} else {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return "", "", 0, false
		}
		name = fields[0]
		rest = fields[1]
	}
	valToken := rest
	if sp := strings.IndexAny(rest, " \t"); sp > 0 {
		valToken = rest[:sp]
	}
	v, valid := parseFiniteFloat(valToken)
	if !valid || name == "" {
		return "", "", 0, false
	}
	return name, labels, v, true
}

func findClosingBrace(s string) int {
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '}':
			return i
		}
	}
	return -1
}

// cpuModeLabel parses Prometheus text-exposition label pairs respecting quoted
// string boundaries and backslash escapes, returning the value of the "mode" label.
func cpuModeLabel(labels string) string {
	for rest := labels; rest != ""; {
		rest = strings.TrimLeft(rest, " \t,")
		eq := strings.IndexByte(rest, '=')
		if eq < 0 {
			return ""
		}
		key := strings.TrimSpace(rest[:eq])
		rest = strings.TrimLeft(rest[eq+1:], " \t")
		if rest == "" || rest[0] != '"' {
			return ""
		}
		val, after, ok := scanQuotedLabelValue(rest[1:])
		if !ok {
			return ""
		}
		if key == "mode" {
			return val
		}
		rest = after
	}
	return ""
}

func scanQuotedLabelValue(s string) (val, rest string, ok bool) {
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

func (c *Client) readProcHostStats() (HostStats, bool) {
	root, err := os.OpenRoot(c.procRoot)
	if err != nil {
		return HostStats{}, false
	}
	defer func() { _ = root.Close() }()

	var stats HostStats
	hasAny := false

	if data, err := readProcFile(root, "meminfo", c.maxResponseBytes); err == nil {
		if total, avail, ok := parseProcMeminfo(data); ok {
			stats.MemTotalBytes = total
			stats.MemAvailableBytes = avail
			hasAny = true
		}
	}
	if data, err := readProcFile(root, "loadavg", c.maxResponseBytes); err == nil {
		if l1, l5, l15, ok := parseProcLoadavg(data); ok {
			stats.LoadAvg1 = l1
			stats.LoadAvg5 = l5
			stats.LoadAvg15 = l15
			hasAny = true
		}
	}
	if data, err := readProcFile(root, "stat", c.maxResponseBytes); err == nil {
		if cpuPct, ok := parseProcStatCPU(data); ok {
			stats.CPUUsagePercent = cpuPct
			hasAny = true
		}
	}

	if !hasAny {
		return HostStats{}, false
	}
	stats.Source = HostSourceProcFS
	finalizeHostStats(&stats)
	return stats, true
}

func readProcFile(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readBounded(f, maxBytes)
}

func parseProcMeminfo(data []byte) (totalBytes, availBytes uint64, ok bool) {
	var memFree, buffers, cached uint64
	hasTotal := false
	hasAvail := false

	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		fields := strings.Fields(string(line))
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || kb > math.MaxUint64/1024 {
			continue
		}
		valBytes := kb * 1024
		switch fields[0] {
		case "MemTotal:":
			totalBytes = valBytes
			hasTotal = true
		case "MemAvailable:":
			availBytes = valBytes
			hasAvail = true
		case "MemFree:":
			memFree = valBytes
		case "Buffers:":
			buffers = valBytes
		case "Cached:":
			cached = valBytes
		}
	}
	if !hasTotal {
		return 0, 0, false
	}
	if !hasAvail {
		availBytes = satAddUint64(satAddUint64(memFree, buffers), cached)
	}
	return totalBytes, availBytes, true
}

func parseProcLoadavg(data []byte) (l1, l5, l15 float64, ok bool) {
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, 0, 0, false
	}
	v1, ok1 := parseFiniteFloat(fields[0])
	v5, ok5 := parseFiniteFloat(fields[1])
	v15, ok15 := parseFiniteFloat(fields[2])
	if !ok1 || !ok5 || !ok15 || v1 < 0 || v5 < 0 || v15 < 0 {
		return 0, 0, 0, false
	}
	return round2(v1), round2(v5), round2(v15), true
}

func parseProcStatCPU(data []byte) (float64, bool) {
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		fields := strings.Fields(string(line))
		if len(fields) < 5 || fields[0] != "cpu" {
			continue
		}
		var total, idle uint64
		for i := 1; i < len(fields); i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil || v > math.MaxUint64-total {
				return 0, false
			}
			total += v
			if i == 4 || i == 5 { // idle + iowait
				idle += v
			}
		}
		if total == 0 {
			return 0, false
		}
		busy := float64(total-idle) * 100.0 / float64(total)
		return clampPercent(busy), true
	}
	return 0, false
}

func finalizeHostStats(s *HostStats) {
	if s.MemTotalBytes == 0 {
		return
	}
	avail := min(s.MemAvailableBytes, s.MemTotalBytes)
	used := s.MemTotalBytes - avail
	s.MemUsedPercent = clampPercent(float64(used) * 100.0 / float64(s.MemTotalBytes))
}

func satAddUint64(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

func floatToUint64(v float64) uint64 {
	if math.IsNaN(v) || v <= 0 {
		return 0
	}
	if v >= math.Ldexp(1, 64) {
		return math.MaxUint64
	}
	return uint64(math.Round(v))
}
