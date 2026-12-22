package lgtmclient

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/abeta-dev/go-libs/urlguard"
	"github.com/stretchr/testify/require"
)

type stubRoundTripper struct {
	fn func(*http.Request) (*http.Response, error)
}

func (s stubRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return s.fn(req)
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) {
	return 0, e.err
}

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

func TestNewValidationAndDefaults(t *testing.T) {
	t.Run("public https endpoints pass strict default ssrf validation", func(t *testing.T) {
		c, err := New(Endpoints{
			Prometheus:    "https://prom.example.com/",
			Loki:          "https://loki.example.com/loki/",
			Tempo:         "https://tempo.example.com",
			Alertmanager:  "https://am.example.com/",
			Grafana:       "https://grafana.example.com/obs/",
			OTelCollector: "https://otel.example.com",
			Pyroscope:     "https://pyroscope.example.com",
			NodeExporter:  "https://node.example.com",
		}, nil)
		require.NoError(t, err)
		require.Equal(t, "https://prom.example.com", c.endpoints.Prometheus)
		require.Equal(t, "https://loki.example.com/loki", c.endpoints.Loki)
		require.Equal(t, "https://grafana.example.com/obs", c.endpoints.Grafana)
		require.Equal(t, DefaultTimeout, c.timeout)
		require.Equal(t, DefaultCacheTTL, c.cacheTTL)
		require.Equal(t, DefaultMaxResponseBytes, c.maxResponseBytes)
		require.Equal(t, DefaultProcRoot, c.procRoot)
	})

	t.Run("rejects ssrf private loopback metadata single-label credentials scheme and query", func(t *testing.T) {
		cases := []struct {
			name    string
			ep      Endpoints
			opts    []Option
			wantErr error
		}{
			{
				name:    "loopback blocked by default",
				ep:      Endpoints{Prometheus: "http://127.0.0.1:9090"},
				wantErr: urlguard.ErrBlockedIP,
			},
			{
				name:    "private rfc1918 blocked by default",
				ep:      Endpoints{Loki: "http://10.0.0.5:3100"},
				wantErr: urlguard.ErrBlockedIP,
			},
			{
				name:    "cloud metadata blocked by default",
				ep:      Endpoints{Tempo: "http://169.254.169.254"},
				wantErr: urlguard.ErrBlockedIP,
			},
			{
				name:    "single label host blocked by default",
				ep:      Endpoints{Alertmanager: "http://alertmanager:9093"},
				wantErr: urlguard.ErrHostNotAllowed,
			},
			{
				name:    "non http scheme rejected even with private networks",
				ep:      Endpoints{Grafana: "ftp://127.0.0.1:3000"},
				opts:    []Option{WithAllowPrivateNetworks(true)},
				wantErr: urlguard.ErrSchemeNotAllowed,
			},
			{
				name:    "embedded credentials rejected and redacted",
				ep:      Endpoints{Prometheus: "https://admin:super-secret-token@prom.example.com"},
				wantErr: urlguard.ErrUserInfoNotAllowed,
			},
			{
				name:    "embedded credentials rejected even with private networks",
				ep:      Endpoints{Prometheus: "http://admin:super-secret-token@127.0.0.1:9090"},
				opts:    []Option{WithAllowPrivateNetworks(true)},
				wantErr: urlguard.ErrUserInfoNotAllowed,
			},
			{
				name: "query string in base endpoint rejected",
				ep:   Endpoints{Loki: "http://127.0.0.1:3100?token=abc"},
				opts: []Option{WithAllowPrivateNetworks(true)},
			},
			{
				name: "bare force query rejected",
				ep:   Endpoints{Prometheus: "https://prom.example.com?"},
			},
			{
				name: "fragment in base endpoint rejected",
				ep:   Endpoints{Tempo: "http://127.0.0.1:3200#frag"},
				opts: []Option{WithAllowPrivateNetworks(true)},
			},
			{
				name: "bare fragment rejected",
				ep:   Endpoints{Tempo: "https://tempo.example.com#"},
			},
			{
				name:    "dot-dot path traversal rejected",
				ep:      Endpoints{Prometheus: "https://prom.example.com/proxy/../admin"},
				wantErr: urlguard.ErrInvalidURL,
			},
			{
				name:    "dot path segment rejected",
				ep:      Endpoints{Prometheus: "https://prom.example.com/./metrics"},
				wantErr: urlguard.ErrInvalidURL,
			},
			{
				name:    "double percent encoding rejected",
				ep:      Endpoints{Prometheus: "https://prom.example.com/proxy/%252e%252e"},
				wantErr: urlguard.ErrInvalidURL,
			},
			{
				name:    "percent encoded slash rejected",
				ep:      Endpoints{Prometheus: "https://prom.example.com/proxy%2Fadmin"},
				wantErr: urlguard.ErrInvalidURL,
			},
			{
				name:    "percent encoded null byte rejected",
				ep:      Endpoints{Prometheus: "https://prom.example.com/proxy%00"},
				wantErr: urlguard.ErrInvalidURL,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := New(tc.ep, tc.opts...)
				require.Error(t, err)
				require.ErrorIs(t, err, ErrInvalidEndpoint)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
				}
				require.NotContains(t, err.Error(), "super-secret-token")
			})
		}
	})

	t.Run("allows loopback and single label hosts when private networks opted in", func(t *testing.T) {
		c, err := New(
			Endpoints{
				Prometheus:    "http://prometheus:9090/",
				Loki:          "http://127.0.0.1:3100",
				OTelCollector: "http://10.20.0.8:13133/",
			},
			WithAllowPrivateNetworks(true),
		)
		require.NoError(t, err)
		require.Equal(t, "http://prometheus:9090", c.endpoints.Prometheus)
		require.Equal(t, "http://127.0.0.1:3100", c.endpoints.Loki)
		require.Equal(t, "http://10.20.0.8:13133", c.endpoints.OTelCollector)
	})

	t.Run("invalid numeric and string options fail closed", func(t *testing.T) {
		tooMany := make(http.Header, maxCustomHeaders+1)
		for i := range maxCustomHeaders + 1 {
			tooMany.Set("X-H-"+strings.Repeat("a", i+1), "v")
		}
		invalidOpts := []Option{
			WithTimeout(0),
			WithTimeout(-time.Second),
			WithCacheTTL(-time.Millisecond),
			WithMaxResponseBytes(0),
			WithMaxResponseBytes(-1),
			WithMaxResponseBytes(math.MaxInt64),
			WithProcRoot("   "),
			WithHeaders(tooMany),
			WithHeaders(http.Header{"": {"v"}}),
			WithHeaders(http.Header{"Bad Name": {"v"}}),
			WithHeaders(http.Header{"Host": {"evil.example.com"}}),
			WithHeaders(http.Header{"Content-Length": {"10"}}),
			WithHeaders(http.Header{"Authorization": {"Bearer sec\r\nX-Injected: 1"}}),
			WithHeaders(http.Header{"Authorization": {"Bearer sec\x00ret"}}),
			WithHeaders(http.Header{"Authorization": {"Bearer sec\u202eret"}}),
			WithHeaders(http.Header{"Authorization": {"Bearer \xffinvalid"}}),
		}
		for _, opt := range invalidOpts {
			_, err := New(Endpoints{}, opt)
			require.ErrorIs(t, err, ErrInvalidConfig)
			require.NotContains(t, err.Error(), "Bearer")
		}
	})

	t.Run("valid headers cloned defensively and nil/zero client fails closed", func(t *testing.T) {
		hdrs := http.Header{
			"Authorization": {"Bearer\ttoken-secret-value"},
			"X-Scope-OrgID": {"tenant-1"},
			"Accept":        {"application/json"},
		}
		c, err := New(Endpoints{Prometheus: "https://prom.example.com"}, WithHeaders(hdrs))
		require.NoError(t, err)
		hdrs.Set("Authorization", "mutated")
		require.Equal(t, "Bearer\ttoken-secret-value", c.headers.Get("Authorization"))

		for _, bad := range []*Client{nil, {}} {
			_, err := bad.ProbeStack(context.Background())
			require.ErrorIs(t, err, ErrInvalidConfig)
			_, err = bad.QueryPrometheusInstant(context.Background(), "up")
			require.ErrorIs(t, err, ErrInvalidConfig)
			_, err = bad.QueryLokiLogs(context.Background(), `{a="b"}`, 10, time.Minute)
			require.ErrorIs(t, err, ErrInvalidConfig)
			_, err = bad.ActiveAlerts(context.Background())
			require.ErrorIs(t, err, ErrInvalidConfig)
			_, err = bad.ReadHostStats(context.Background())
			require.ErrorIs(t, err, ErrInvalidConfig)
		}
	})
}

func TestNewHTTPClientOptions(t *testing.T) {
	t.Run("custom http client with nil transport uses hardened default and inherits timeout", func(t *testing.T) {
		custom := &http.Client{Timeout: 7 * time.Second}
		c, err := New(Endpoints{}, WithHTTPClient(custom), WithClock(nil))
		require.NoError(t, err)
		require.Equal(t, 7*time.Second, c.timeout)
		require.Equal(t, 7*time.Second, c.httpClient.Timeout)
		require.NotNil(t, c.httpClient.Transport)
		require.NotNil(t, c.httpClient.CheckRedirect)
		require.Nil(t, custom.Transport)
	})

	t.Run("custom transport hardened and explicit timeout overrides", func(t *testing.T) {
		tr := &http.Transport{
			TLSHandshakeTimeout:   20 * time.Second,
			ResponseHeaderTimeout: 1 * time.Second,
		}
		custom := &http.Client{Timeout: 10 * time.Second, Transport: tr}

		c1, err := New(Endpoints{}, WithHTTPClient(custom))
		require.NoError(t, err)
		ht1 := c1.httpClient.Transport.(*http.Transport)
		require.Equal(t, 10*time.Second, ht1.TLSHandshakeTimeout)
		require.Equal(t, 1*time.Second, ht1.ResponseHeaderTimeout)
		require.Nil(t, ht1.Proxy)
		require.Nil(t, ht1.DialTLSContext)

		c2, err := New(Endpoints{}, WithHTTPClient(custom), WithTimeout(2*time.Second))
		require.NoError(t, err)
		ht2 := c2.httpClient.Transport.(*http.Transport)
		require.Equal(t, 2*time.Second, ht2.TLSHandshakeTimeout)
		require.Equal(t, 2*time.Second, ht2.ResponseHeaderTimeout)
	})

	t.Run("non-http.Transport rejected unless private networks allowed", func(t *testing.T) {
		custom := &http.Client{
			Transport: stubRoundTripper{fn: func(*http.Request) (*http.Response, error) {
				return nil, errors.New("boom")
			}},
		}
		_, err := New(Endpoints{}, WithHTTPClient(custom))
		require.ErrorIs(t, err, ErrInvalidConfig)

		c, err := New(Endpoints{}, WithHTTPClient(custom), WithAllowPrivateNetworks(true))
		require.NoError(t, err)
		require.NotNil(t, c.httpClient.Transport)
	})
}

func TestInternalHelpers(t *testing.T) {
	require.ErrorIs(t, unwrapURLGuardSentinel(errors.New("unmatched")), urlguard.ErrInvalidURL)
	require.ErrorIs(t, unwrapURLGuardSentinel(urlguard.ErrBlockedIP), urlguard.ErrBlockedIP)

	require.Equal(t, "", sanitizeToken("   ", 10))
	require.Equal(t, "", sanitizeToken("abc", 0))
	require.Equal(t, "bad_data", sanitizeToken("bad_data\x00\u202e\xff", 32))
	require.Equal(t, "ab", sanitizeToken("abcdef", 2))

	require.Equal(t, 0.0, clampPercent(math.NaN()))
	require.Equal(t, 0.0, clampPercent(math.Inf(1)))
	require.Equal(t, 0.0, clampPercent(-5))
	require.Equal(t, 100.0, clampPercent(150))
	require.Equal(t, 42.35, clampPercent(42.346))

	require.Equal(t, uint64(0), floatToUint64(math.NaN()))
	require.Equal(t, uint64(0), floatToUint64(-10))
	require.Equal(t, uint64(math.MaxUint64), floatToUint64(1e30))
	require.Equal(t, uint64(42), floatToUint64(41.6))
	require.Equal(t, uint64(math.MaxUint64), satAddUint64(math.MaxUint64-1, 10))
	require.Equal(t, uint64(5), satAddUint64(2, 3))

	require.Equal(t, "", firstNonEmpty(" ", "\t"))
	require.Equal(t, "ok", firstNonEmpty("", " ok "))

	require.True(t, isTimeoutErr(context.DeadlineExceeded))
	require.True(t, isTimeoutErr(timeoutNetErr{}))
	require.False(t, isTimeoutErr(errors.New("other")))

	_, err := readBounded(errReader{err: io.ErrUnexpectedEOF}, 16)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	_, err = readBounded(strings.NewReader("12345"), 4)
	require.ErrorIs(t, err, ErrResponseTooLarge)
	data, err := readBounded(strings.NewReader("1234"), 4)
	require.NoError(t, err)
	require.Equal(t, "1234", string(data))

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, classifyTransportErr(canceledCtx, "prometheus", errors.New("x")), context.Canceled)
	require.ErrorIs(t, classifyTransportErr(context.Background(), "prometheus", urlguard.ErrBlockedIP), ErrInvalidEndpoint)
	require.ErrorIs(t, classifyTransportErr(context.Background(), "prometheus", timeoutNetErr{}), context.DeadlineExceeded)
	require.Equal(t, "canceled", classifyProbeErr(canceledCtx, context.Canceled))
	require.Equal(t, "timeout", classifyProbeErr(context.Background(), timeoutNetErr{}))
	require.Equal(t, "redirect blocked", classifyProbeErr(context.Background(), urlguard.ErrTooManyRedirects))
	require.Equal(t, "endpoint blocked", classifyProbeErr(context.Background(), urlguard.ErrBlockedIP))
	require.Equal(t, "unreachable", classifyProbeErr(context.Background(), errors.New("dial tcp")))
}
