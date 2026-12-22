package lgtmclient

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/abeta-dev/go-libs/urlguard"
)

const (
	// DefaultTimeout is the default per-request HTTP timeout.
	DefaultTimeout = 3 * time.Second
	// DefaultCacheTTL is the default TTL for cached ProbeStack results.
	DefaultCacheTTL = 5 * time.Second
	// DefaultMaxResponseBytes is the default cap on HTTP and procfs reads (2 MiB).
	DefaultMaxResponseBytes int64 = 2 * 1024 * 1024
	// DefaultProcRoot is the default Linux procfs root directory.
	DefaultProcRoot = "/proc"
	// DefaultLokiLimit is the default log entry limit when QueryLokiLogs receives limit <= 0.
	DefaultLokiLimit = 100
	// MaxLokiLimit is the maximum log entry limit permitted by QueryLokiLogs.
	MaxLokiLimit = 5000
	// DefaultLokiSince is the default lookback window when QueryLokiLogs receives since <= 0.
	DefaultLokiSince = time.Hour

	// ComponentPrometheus is the canonical name reported for Prometheus.
	ComponentPrometheus = "prometheus"
	// ComponentLoki is the canonical name reported for Grafana Loki.
	ComponentLoki = "loki"
	// ComponentTempo is the canonical name reported for Grafana Tempo.
	ComponentTempo = "tempo"
	// ComponentAlertmanager is the canonical name reported for Alertmanager.
	ComponentAlertmanager = "alertmanager"
	// ComponentGrafana is the canonical name reported for Grafana.
	ComponentGrafana = "grafana"
	// ComponentOTelCollector is the canonical name reported for OpenTelemetry Collector.
	ComponentOTelCollector = "otel-collector"
	// ComponentPyroscope is the canonical name reported for Grafana Pyroscope.
	ComponentPyroscope = "pyroscope"
	// ComponentNodeExporter is the canonical name reported for Prometheus node_exporter.
	ComponentNodeExporter = "node-exporter"

	// HostSourceNodeExporter identifies host stats scraped from node_exporter.
	HostSourceNodeExporter = "node_exporter"
	// HostSourceProcFS identifies host stats read from Linux procfs files.
	HostSourceProcFS = "procfs"

	maxQueryLength     = 16 * 1024
	maxProbeDrainBytes = 64 * 1024
	maxCustomHeaders   = 32
)

var (
	// ErrInvalidConfig is returned when client options fail validation.
	ErrInvalidConfig = errors.New("lgtmclient: invalid configuration")
	// ErrInvalidEndpoint is returned when an endpoint URL fails syntax, scheme, credential, or SSRF validation.
	ErrInvalidEndpoint = errors.New("lgtmclient: invalid endpoint url")
	// ErrNotConfigured is returned when a query targets an unconfigured component endpoint.
	ErrNotConfigured = errors.New("lgtmclient: component endpoint not configured")
	// ErrInvalidQuery is returned when a PromQL or LogQL query expression is empty or exceeds bounds.
	ErrInvalidQuery = errors.New("lgtmclient: invalid query")
	// ErrHTTPStatus is returned when an upstream LGTM endpoint responds with a non-2xx HTTP status code.
	ErrHTTPStatus = errors.New("lgtmclient: unexpected http status")
	// ErrResponseTooLarge is returned when an upstream response exceeds the configured MaxResponseBytes cap.
	ErrResponseTooLarge = errors.New("lgtmclient: response exceeds maximum size")
	// ErrInvalidResponse is returned when an upstream payload cannot be decoded or reports an API error.
	ErrInvalidResponse = errors.New("lgtmclient: invalid upstream response")
	// ErrHostStatsUnavailable is returned when neither NodeExporter nor procfs yields usable host metrics.
	ErrHostStatsUnavailable = errors.New("lgtmclient: host stats unavailable")
)

// Endpoints holds optional base URLs for components of an LGTM observability stack.
// Empty fields are treated as unconfigured.
type Endpoints struct {
	Prometheus    string `json:"prometheus,omitempty"`
	Loki          string `json:"loki,omitempty"`
	Tempo         string `json:"tempo,omitempty"`
	Alertmanager  string `json:"alertmanager,omitempty"`
	Grafana       string `json:"grafana,omitempty"`
	OTelCollector string `json:"otel_collector,omitempty"`
	Pyroscope     string `json:"pyroscope,omitempty"`
	NodeExporter  string `json:"node_exporter,omitempty"`
}

// Option configures a Client constructed with New.
type Option func(*clientConfig)

type clientConfig struct {
	httpClient           *http.Client
	headers              http.Header
	timeout              time.Duration
	timeoutSet           bool
	cacheTTL             time.Duration
	maxResponseBytes     int64
	allowPrivateNetworks bool
	now                  func() time.Time
	procRoot             string
}

func defaultClientConfig() clientConfig {
	return clientConfig{
		timeout:          DefaultTimeout,
		cacheTTL:         DefaultCacheTTL,
		maxResponseBytes: DefaultMaxResponseBytes,
		now:              time.Now,
		procRoot:         DefaultProcRoot,
	}
}

// WithHTTPClient injects a custom *http.Client (shallow-cloned so redirects
// remain blocked and timeouts stay bounded). When WithAllowPrivateNetworks(false)
// is active (the default), Transport must be nil or *http.Transport so dial-time
// SSRF guards remain enforced; non-*http.Transport implementations fail closed
// with ErrInvalidConfig.
func WithHTTPClient(client *http.Client) Option {
	return func(c *clientConfig) {
		c.httpClient = client
	}
}

// WithHeaders attaches validated HTTP headers (such as Authorization or
// X-Scope-OrgID for authenticated/multi-tenant LGTM stacks) to every outbound
// request while preserving strict default urlguard SSRF enforcement. Header
// names must be valid RFC 9110 tokens and may not override transport framing
// headers (Host, Content-Length, Transfer-Encoding, Connection, TE, Upgrade,
// Proxy-Connection, Keep-Alive); values must be valid UTF-8 free of CR/LF,
// NUL, control, and Unicode format characters. Header values are defensively
// cloned and never echoed in error messages.
func WithHeaders(headers http.Header) Option {
	cloned := headers.Clone()
	return func(c *clientConfig) {
		c.headers = cloned
	}
}

// WithTimeout sets the per-request HTTP timeout (default DefaultTimeout = 3s).
// Non-positive durations fail validation with ErrInvalidConfig.
func WithTimeout(d time.Duration) Option {
	return func(c *clientConfig) {
		c.timeout = d
		c.timeoutSet = true
	}
}

// WithCacheTTL sets the short-TTL cache duration for ProbeStack (default
// DefaultCacheTTL = 5s). Passing 0 disables caching; negative durations fail
// validation with ErrInvalidConfig.
func WithCacheTTL(d time.Duration) Option {
	return func(c *clientConfig) {
		c.cacheTTL = d
	}
}

// WithMaxResponseBytes sets the maximum bytes read from any upstream HTTP
// response or procfs file (default DefaultMaxResponseBytes = 2 MiB).
func WithMaxResponseBytes(n int64) Option {
	return func(c *clientConfig) {
		c.maxResponseBytes = n
	}
}

// WithAllowPrivateNetworks opts into permitting loopback, RFC1918 private,
// link-local, and single-label internal hostnames (such as Docker/Kubernetes
// service names like http://prometheus:9090). Defaults to false (strict
// go-libs/urlguard SSRF enforcement). Scheme, syntax, embedded-credential, and
// redirect-blocking checks remain enforced regardless of this setting.
func WithAllowPrivateNetworks(allow bool) Option {
	return func(c *clientConfig) {
		c.allowPrivateNetworks = allow
	}
}

// WithClock injects a deterministic clock for cache TTL expiration, timestamps,
// and Loki query windows. Passing nil is ignored.
func WithClock(nowFn func() time.Time) Option {
	return func(c *clientConfig) {
		if nowFn != nil {
			c.now = nowFn
		}
	}
}

// WithProcRoot sets the procfs root directory used by ReadHostStats when
// falling back to Linux /proc files (default DefaultProcRoot = "/proc").
func WithProcRoot(dir string) Option {
	return func(c *clientConfig) {
		c.procRoot = dir
	}
}

// Client is a goroutine-safe, SSRF-hardened client for probing LGTM stack
// health, running bounded Prometheus/Loki/Alertmanager queries, and reading
// host resource statistics.
type Client struct {
	endpoints        Endpoints
	httpClient       *http.Client
	headers          http.Header
	httpMethod       string
	timeout          time.Duration
	cacheTTL         time.Duration
	maxResponseBytes int64
	now              func() time.Time
	procRoot         string

	probeMu           sync.Mutex
	probeCache        StackHealth
	probeCacheValid   bool
	probeCacheExpires time.Time
	probeInflight     *probeCall
}

// New validates all options and configured non-empty endpoint URLs and returns
// an initialized LGTM Client.
func New(endpoints Endpoints, opts ...Option) (*Client, error) {
	cfg := defaultClientConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if err := validateClientConfig(cfg); err != nil {
		return nil, err
	}

	headers, err := validateHeaders(cfg.headers)
	if err != nil {
		return nil, err
	}

	guardOpts := buildGuardOptions(cfg.allowPrivateNetworks)
	normalized, err := validateEndpoints(endpoints, guardOpts)
	if err != nil {
		return nil, err
	}

	httpClient, effectiveTimeout, err := buildHTTPClient(cfg, guardOpts)
	if err != nil {
		return nil, err
	}

	return &Client{
		endpoints:        normalized,
		httpClient:       httpClient,
		headers:          headers,
		httpMethod:       http.MethodGet,
		timeout:          effectiveTimeout,
		cacheTTL:         cfg.cacheTTL,
		maxResponseBytes: cfg.maxResponseBytes,
		now:              cfg.now,
		procRoot:         strings.TrimSpace(cfg.procRoot),
	}, nil
}

func (c *Client) ready(ctx context.Context) error {
	if c == nil || c.httpClient == nil || c.now == nil {
		return fmt.Errorf("%w: client is not initialized", ErrInvalidConfig)
	}
	return ctx.Err()
}

func validateClientConfig(cfg clientConfig) error {
	switch {
	case cfg.timeout <= 0:
		return fmt.Errorf("%w: timeout must be positive", ErrInvalidConfig)
	case cfg.cacheTTL < 0:
		return fmt.Errorf("%w: cache ttl must be non-negative", ErrInvalidConfig)
	case cfg.maxResponseBytes <= 0 || cfg.maxResponseBytes == math.MaxInt64:
		return fmt.Errorf("%w: max response bytes must be between 1 and math.MaxInt64-1", ErrInvalidConfig)
	case strings.TrimSpace(cfg.procRoot) == "":
		return fmt.Errorf("%w: proc root must not be empty", ErrInvalidConfig)
	default:
		return nil
	}
}

var forbiddenHeaderNames = map[string]struct{}{
	"host":              {},
	"content-length":    {},
	"transfer-encoding": {},
	"connection":        {},
	"te":                {},
	"upgrade":           {},
	"proxy-connection":  {},
	"keep-alive":        {},
}

func validateHeaders(raw http.Header) (http.Header, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxCustomHeaders {
		return nil, fmt.Errorf("%w: too many custom headers", ErrInvalidConfig)
	}
	out := make(http.Header, len(raw))
	for name, vals := range raw {
		if !isValidHTTPToken(name) {
			return nil, fmt.Errorf("%w: invalid header name", ErrInvalidConfig)
		}
		if _, blocked := forbiddenHeaderNames[strings.ToLower(name)]; blocked {
			return nil, fmt.Errorf("%w: forbidden header name", ErrInvalidConfig)
		}
		cleanedVals := make([]string, len(vals))
		for i, v := range vals {
			if !isValidHeaderValue(v) {
				return nil, fmt.Errorf("%w: invalid header value", ErrInvalidConfig)
			}
			cleanedVals[i] = v
		}
		out[http.CanonicalHeaderKey(name)] = cleanedVals
	}
	return out, nil
}

func isValidHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return true
}

func isValidHeaderValue(v string) bool {
	if !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if r == '\t' {
			continue
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

func buildGuardOptions(allowPrivate bool) []urlguard.Option {
	opts := make([]urlguard.Option, 0, 3)
	opts = append(opts, urlguard.WithAllowedSchemes("http", "https"))
	if allowPrivate {
		opts = append(opts, urlguard.WithAllowPrivateIPs(), urlguard.WithAllowSingleLabelHost(true))
	}
	return opts
}

func validateEndpoints(ep Endpoints, guardOpts []urlguard.Option) (Endpoints, error) {
	var out Endpoints
	pairs := []struct {
		name string
		raw  string
		dst  *string
	}{
		{ComponentPrometheus, ep.Prometheus, &out.Prometheus},
		{ComponentLoki, ep.Loki, &out.Loki},
		{ComponentTempo, ep.Tempo, &out.Tempo},
		{ComponentAlertmanager, ep.Alertmanager, &out.Alertmanager},
		{ComponentGrafana, ep.Grafana, &out.Grafana},
		{ComponentOTelCollector, ep.OTelCollector, &out.OTelCollector},
		{ComponentPyroscope, ep.Pyroscope, &out.Pyroscope},
		{ComponentNodeExporter, ep.NodeExporter, &out.NodeExporter},
	}
	for _, p := range pairs {
		cleaned, err := validateEndpointURL(p.name, p.raw, guardOpts)
		if err != nil {
			return Endpoints{}, err
		}
		*p.dst = cleaned
	}
	return out, nil
}

func validateEndpointURL(name, raw string, guardOpts []urlguard.Option) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := urlguard.Validate(trimmed, guardOpts...)
	if err != nil {
		return "", fmt.Errorf("%w (%s): %w", ErrInvalidEndpoint, name, unwrapURLGuardSentinel(err))
	}
	if strings.ContainsAny(trimmed, "?#") || parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%w (%s): base endpoint must not contain query or fragment", ErrInvalidEndpoint, name)
	}
	if err := validateEndpointPath(parsed); err != nil {
		return "", fmt.Errorf("%w (%s): %w", ErrInvalidEndpoint, name, err)
	}
	canonical := *parsed
	canonical.Path = strings.TrimRight(canonical.Path, "/")
	canonical.RawPath = ""
	return canonical.String(), nil
}

func validateEndpointPath(u *url.URL) error {
	escaped := strings.ToLower(u.EscapedPath())
	for _, forbidden := range []string{"%00", "%25", "%2e", "%2f", "%5c"} {
		if strings.Contains(escaped, forbidden) {
			return urlguard.ErrInvalidURL
		}
	}
	for seg := range strings.SplitSeq(u.Path, "/") {
		if seg == "." || seg == ".." {
			return urlguard.ErrInvalidURL
		}
	}
	return nil
}

var urlGuardSentinels = []error{
	urlguard.ErrBlockedIP,
	urlguard.ErrHostNotAllowed,
	urlguard.ErrSchemeNotAllowed,
	urlguard.ErrUserInfoNotAllowed,
	urlguard.ErrTooManyRedirects,
	urlguard.ErrResolutionFailed,
	urlguard.ErrURLTooLong,
	urlguard.ErrEmptyURL,
	urlguard.ErrInvalidURL,
}

func unwrapURLGuardSentinel(err error) error {
	for _, sentinel := range urlGuardSentinels {
		if errors.Is(err, sentinel) {
			return sentinel
		}
	}
	return urlguard.ErrInvalidURL
}

func buildHTTPClient(cfg clientConfig, guardOpts []urlguard.Option) (*http.Client, time.Duration, error) {
	timeout := cfg.timeout
	if cfg.httpClient != nil && !cfg.timeoutSet && cfg.httpClient.Timeout > 0 {
		timeout = cfg.httpClient.Timeout
	}

	redirectOpts := append(slices.Clone(guardOpts), urlguard.WithMaxRedirects(0))
	checkRedirect := urlguard.SafeCheckRedirect(redirectOpts...)
	safeDial := urlguard.SafeDialContext(&net.Dialer{Timeout: timeout}, guardOpts...)

	newDefaultTransport := func() *http.Transport {
		return &http.Transport{
			Proxy:                 nil,
			DialContext:           safeDial,
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       30 * time.Second,
		}
	}

	if cfg.httpClient == nil {
		return &http.Client{
			Timeout:       timeout,
			Transport:     newDefaultTransport(),
			CheckRedirect: checkRedirect,
		}, timeout, nil
	}

	cloned := *cfg.httpClient
	cloned.Timeout = timeout
	cloned.CheckRedirect = checkRedirect

	switch tr := cloned.Transport.(type) {
	case nil:
		cloned.Transport = newDefaultTransport()
	case *http.Transport:
		cloned.Transport = hardenTransport(tr, safeDial, timeout, cfg.timeoutSet)
	default:
		if !cfg.allowPrivateNetworks {
			return nil, 0, fmt.Errorf("%w: custom http.Client transport %T requires *http.Transport unless private networks are enabled", ErrInvalidConfig, tr)
		}
	}
	return &cloned, timeout, nil
}

func hardenTransport(tr *http.Transport, safeDial urlguard.DialFunc, timeout time.Duration, forceTimeout bool) *http.Transport {
	tr2 := tr.Clone()
	tr2.Proxy = nil
	tr2.DialContext = safeDial
	tr2.Dial = nil //nolint:staticcheck // SA1019: clear deprecated Dial to prevent SSRF bypass
	tr2.DialTLSContext = nil
	tr2.DialTLS = nil //nolint:staticcheck // SA1019: clear deprecated DialTLS to prevent TLS SSRF bypass
	tr2.TLSHandshakeTimeout = enforceTimeout(tr2.TLSHandshakeTimeout, timeout, forceTimeout)
	tr2.ResponseHeaderTimeout = enforceTimeout(tr2.ResponseHeaderTimeout, timeout, forceTimeout)
	return tr2
}

func enforceTimeout(current, limit time.Duration, force bool) time.Duration {
	if force || current <= 0 || current > limit {
		return limit
	}
	return current
}
