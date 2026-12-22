package lgtmclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQueryPrometheusInstant(t *testing.T) {
	var handler func(w http.ResponseWriter, r *http.Request)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r)
	}))
	defer srv.Close()

	c, err := New(
		Endpoints{Prometheus: srv.URL},
		WithAllowPrivateNetworks(true),
		WithMaxResponseBytes(1024),
	)
	require.NoError(t, err)

	t.Run("vector result with finite and non-finite values", func(t *testing.T) {
		handler = func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/api/v1/query", r.URL.Path)
			require.Equal(t, "up", r.URL.Query().Get("query"))
			_, _ = w.Write([]byte(`{
				"status":"success",
				"data":{
					"resultType":"vector",
					"result":[
						{"metric":{"__name__":"up","job":"api"},"value":[1700000000.5,"1"]},
						{"metric":{"__name__":"ratio"},"value":[1700000000,"NaN"]},
						{"metric":{"__name__":"inf_ratio"},"value":[1700000000,"+Inf"]}
					]
				}
			}`))
		}

		samples, err := c.QueryPrometheusInstant(context.Background(), " up ")
		require.NoError(t, err)
		require.Len(t, samples, 1)
		require.Equal(t, "api", samples[0].Metric["job"])
		require.Equal(t, 1.0, samples[0].Value)
		require.Equal(t, time.Unix(1700000000, 500_000_000).UTC(), samples[0].Timestamp)
	})

	t.Run("scalar result finite and NaN", func(t *testing.T) {
		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1700000000,"42.5"]}}`))
		}
		samples, err := c.QueryPrometheusInstant(context.Background(), "42.5")
		require.NoError(t, err)
		require.Len(t, samples, 1)
		require.Equal(t, 42.5, samples[0].Value)

		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1700000000,"NaN"]}}`))
		}
		samples, err = c.QueryPrometheusInstant(context.Background(), "0/0")
		require.NoError(t, err)
		require.Empty(t, samples)
		require.NotNil(t, samples)
	})

	t.Run("error responses and malformed payloads", func(t *testing.T) {
		badPayloads := []struct {
			name    string
			status  int
			body    string
			wantErr error
		}{
			{"http 500 redacted", http.StatusInternalServerError, "secret-token-leak", ErrHTTPStatus},
			{"oversize body", http.StatusOK, strings.Repeat("a", 2048), ErrResponseTooLarge},
			{"invalid json", http.StatusOK, "{broken", ErrInvalidResponse},
			{"api error with type", http.StatusOK, `{"status":"error","errorType":"bad_data","error":"verbose"}`, ErrInvalidResponse},
			{"api error empty type", http.StatusOK, `{"status":"error"}`, ErrInvalidResponse},
			{"unsupported result type", http.StatusOK, `{"status":"success","data":{"resultType":"matrix","result":[]}}`, ErrInvalidResponse},
			{"invalid vector json", http.StatusOK, `{"status":"success","data":{"resultType":"vector","result":{}}}`, ErrInvalidResponse},
			{"invalid scalar json", http.StatusOK, `{"status":"success","data":{"resultType":"scalar","result":{}}}`, ErrInvalidResponse},
			{"missing tuple element vector", http.StatusOK, `{"status":"success","data":{"resultType":"vector","result":[{"value":[1]}]}}`, ErrInvalidResponse},
			{"missing tuple element scalar", http.StatusOK, `{"status":"success","data":{"resultType":"scalar","result":[1]}}`, ErrInvalidResponse},
			{"bad timestamp", http.StatusOK, `{"status":"success","data":{"resultType":"scalar","result":["bad","1"]}}`, ErrInvalidResponse},
			{"out of range timestamp", http.StatusOK, `{"status":"success","data":{"resultType":"scalar","result":[-5,"1"]}}`, ErrInvalidResponse},
			{"non string value", http.StatusOK, `{"status":"success","data":{"resultType":"scalar","result":[1700000000,123]}}`, ErrInvalidResponse},
			{"unparseable value", http.StatusOK, `{"status":"success","data":{"resultType":"scalar","result":[1700000000,"not-a-float"]}}`, ErrInvalidResponse},
		}

		for _, tc := range badPayloads {
			t.Run(tc.name, func(t *testing.T) {
				handler = func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				}
				_, err := c.QueryPrometheusInstant(context.Background(), "up")
				require.ErrorIs(t, err, tc.wantErr)
				require.NotContains(t, err.Error(), "secret-token-leak")
			})
		}
	})

	t.Run("guards for context unconfigured query and request creation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := c.QueryPrometheusInstant(ctx, "up")
		require.ErrorIs(t, err, context.Canceled)

		_, err = c.QueryPrometheusInstant(context.Background(), "   ")
		require.ErrorIs(t, err, ErrInvalidQuery)

		_, err = c.QueryPrometheusInstant(context.Background(), strings.Repeat("a", maxQueryLength+1))
		require.ErrorIs(t, err, ErrInvalidQuery)

		_, err = c.QueryPrometheusInstant(context.Background(), "up\x00metric")
		require.ErrorIs(t, err, ErrInvalidQuery)

		// Custom auth headers forwarded and never leaked in transport errors.
		authClient, err := New(
			Endpoints{Prometheus: "http://127.0.0.1:9090"},
			WithAllowPrivateNetworks(true),
			WithHeaders(http.Header{
				"Authorization": {"Bearer super-secret-jwt-token"},
				"Accept":        {"application/json"},
			}),
			WithHTTPClient(&http.Client{
				Transport: stubRoundTripper{fn: func(req *http.Request) (*http.Response, error) {
					require.Equal(t, "Bearer super-secret-jwt-token", req.Header.Get("Authorization"))
					require.Equal(t, "application/json", req.Header.Get("Accept"))
					return nil, errors.New("dial failed with Authorization: Bearer super-secret-jwt-token")
				}},
			}),
		)
		require.NoError(t, err)
		_, err = authClient.QueryPrometheusInstant(context.Background(), "up")
		require.Error(t, err)
		require.NotContains(t, err.Error(), "super-secret-jwt-token")

		unconfigured, err := New(Endpoints{})
		require.NoError(t, err)
		_, err = unconfigured.QueryPrometheusInstant(context.Background(), "up")
		require.ErrorIs(t, err, ErrNotConfigured)

		// Redirect triggers resp != nil error branch in doGET.
		handler = func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, srv.URL+"/other", http.StatusFound)
		}
		_, err = c.QueryPrometheusInstant(context.Background(), "up")
		require.ErrorIs(t, err, ErrInvalidEndpoint)

		// Body read error branch in doGET.
		customClient, err := New(
			Endpoints{Prometheus: "http://127.0.0.1:9090"},
			WithAllowPrivateNetworks(true),
			WithHTTPClient(&http.Client{
				Transport: stubRoundTripper{fn: func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(errReader{err: errors.New("broken stream")}),
					}, nil
				}},
			}),
		)
		require.NoError(t, err)
		_, err = customClient.QueryPrometheusInstant(context.Background(), "up")
		require.Error(t, err)

		// Invalid HTTP method branch in doGET.
		customClient.httpMethod = "BAD\nMETHOD"
		_, err = customClient.QueryPrometheusInstant(context.Background(), "up")
		require.Error(t, err)
	})
}

func TestQueryLokiLogs(t *testing.T) {
	var handler func(w http.ResponseWriter, r *http.Request)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r)
	}))
	defer srv.Close()

	fixedNow := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	c, err := New(
		Endpoints{Loki: srv.URL},
		WithAllowPrivateNetworks(true),
		WithClock(func() time.Time { return fixedNow }),
	)
	require.NoError(t, err)

	t.Run("parses sorts newest-first clones labels and clamps limit", func(t *testing.T) {
		handler = func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/loki/api/v1/query_range", r.URL.Path)
			require.Equal(t, "2", r.URL.Query().Get("limit"))
			require.Equal(t, "backward", r.URL.Query().Get("direction"))
			_, _ = w.Write([]byte(`{
				"status":"success",
				"data":{
					"result":[
						{
							"stream":{"service":"api","level":"error"},
							"values":[
								["1700000001000000000","older"],
								["bad-short"],
								["1700000003000000000","newest"]
							]
						},
						{
							"stream":{"service":"worker","level":"warn"},
							"values":[
								["1700000002000000000","middle"]
							]
						}
					]
				}
			}`))
		}

		entries, err := c.QueryLokiLogs(context.Background(), `{service="api"}`, 2, 30*time.Minute)
		require.NoError(t, err)
		require.Len(t, entries, 2)
		require.Equal(t, "newest", entries[0].Line)
		require.Equal(t, "middle", entries[1].Line)
		entries[0].Labels["service"] = "mutated"
		require.Equal(t, "worker", entries[1].Labels["service"])
	})

	t.Run("default limit max limit and default since", func(t *testing.T) {
		var gotLimits []string
		handler = func(w http.ResponseWriter, r *http.Request) {
			gotLimits = append(gotLimits, r.URL.Query().Get("limit"))
			_, _ = w.Write([]byte(`{"status":"success","data":{"result":[]}}`))
		}

		entries, err := c.QueryLokiLogs(context.Background(), `{job="a"}`, 0, 0)
		require.NoError(t, err)
		require.Empty(t, entries)

		_, err = c.QueryLokiLogs(context.Background(), `{job="a"}`, MaxLokiLimit+100, time.Minute)
		require.NoError(t, err)
		require.Equal(t, []string{"100", "5000"}, gotLimits)
	})

	t.Run("error cases", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := c.QueryLokiLogs(ctx, `{job="a"}`, 10, time.Minute)
		require.ErrorIs(t, err, context.Canceled)

		_, err = c.QueryLokiLogs(context.Background(), "", 10, time.Minute)
		require.ErrorIs(t, err, ErrInvalidQuery)

		unconfigured, err := New(Endpoints{})
		require.NoError(t, err)
		_, err = unconfigured.QueryLokiLogs(context.Background(), `{job="a"}`, 10, time.Minute)
		require.ErrorIs(t, err, ErrNotConfigured)

		handler = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}
		_, err = c.QueryLokiLogs(context.Background(), `{job="a"}`, 10, time.Minute)
		require.ErrorIs(t, err, ErrHTTPStatus)

		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"status":"error"}`))
		}
		_, err = c.QueryLokiLogs(context.Background(), `{job="a"}`, 10, time.Minute)
		require.ErrorIs(t, err, ErrInvalidResponse)

		// Empty status (e.g. {} from wrong endpoint) fails closed.
		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{}`))
		}
		_, err = c.QueryLokiLogs(context.Background(), `{job="a"}`, 10, time.Minute)
		require.ErrorIs(t, err, ErrInvalidResponse)

		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"status":"success","data":{"result":[{"stream":{},"values":[["not-ns","msg"]]}]}}`))
		}
		_, err = c.QueryLokiLogs(context.Background(), `{job="a"}`, 10, time.Minute)
		require.ErrorIs(t, err, ErrInvalidResponse)

		// Negative entry timestamp rejected.
		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"status":"success","data":{"result":[{"stream":{},"values":[["-100","msg"]]}]}}`))
		}
		_, err = c.QueryLokiLogs(context.Background(), `{job="a"}`, 10, time.Minute)
		require.ErrorIs(t, err, ErrInvalidResponse)

		// Extreme clock / since boundaries clamp cleanly without UnixNano overflow.
		s0, e0 := lokiQueryWindow(time.Date(1960, 1, 1, 0, 0, 0, 0, time.UTC), time.Hour)
		require.Equal(t, int64(0), s0)
		require.Equal(t, int64(0), e0)
		s1, e1 := lokiQueryWindow(time.Date(2400, 1, 1, 0, 0, 0, 0, time.UTC), time.Hour)
		require.Equal(t, maxLokiUnixSec*1e9, e1)
		require.Equal(t, e1-int64(time.Hour), s1)
		s2, e2 := lokiQueryWindow(fixedNow, 200*365*24*time.Hour)
		require.Equal(t, int64(0), s2)
		require.Equal(t, fixedNow.UnixNano(), e2)
	})
}

func TestActiveAlerts(t *testing.T) {
	var handler func(w http.ResponseWriter, r *http.Request)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r)
	}))
	defer srv.Close()

	c, err := New(
		Endpoints{Alertmanager: srv.URL},
		WithAllowPrivateNetworks(true),
	)
	require.NoError(t, err)

	t.Run("filters active alerts normalizes timestamps and sorts deterministically", func(t *testing.T) {
		handler = func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/api/v2/alerts", r.URL.Path)
			require.Equal(t, "true", r.URL.Query().Get("active"))
			_, _ = w.Write([]byte(`[
				{
					"labels":{"alertname":"SuppressedAlert","severity":"warning"},
					"status":{"state":"suppressed"}
				},
				{
					"labels":{"alertname":"ZetaAlert","severity":"critical"},
					"annotations":{"description":"high latency"},
					"startsAt":"2026-12-22T10:00:00+02:00",
					"endsAt":"2026-12-22T11:00:00+02:00",
					"status":{"state":"active"}
				},
				{
					"labels":{"alertname":"AlphaAlert","severity":"critical"},
					"annotations":{"summary":"cpu pegged"},
					"startsAt":"2026-12-22T08:00:00Z",
					"status":{"state":"active"}
				},
				{
					"labels":{},
					"annotations":{},
					"startsAt":"2026-12-22T09:00:00Z",
					"status":{}
				}
			]`))
		}

		alerts, err := c.ActiveAlerts(context.Background())
		require.NoError(t, err)
		require.Len(t, alerts, 3)

		// Newest StartsAt first (09:00Z), then 08:00Z tie-broken alphabetically (AlphaAlert < ZetaAlert).
		require.Equal(t, "alert", alerts[0].Name)
		require.Equal(t, "warning", alerts[0].Severity)
		require.Equal(t, "active", alerts[0].State)

		require.Equal(t, "AlphaAlert", alerts[1].Name)
		require.Equal(t, "cpu pegged", alerts[1].Summary)

		require.Equal(t, "ZetaAlert", alerts[2].Name)
		require.Equal(t, "high latency", alerts[2].Summary)
		require.Equal(t, time.UTC, alerts[2].StartsAt.Location())
		require.Equal(t, time.UTC, alerts[2].EndsAt.Location())
	})

	t.Run("guards and transport errors", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := c.ActiveAlerts(ctx)
		require.ErrorIs(t, err, context.Canceled)

		unconfigured, err := New(Endpoints{})
		require.NoError(t, err)
		_, err = unconfigured.ActiveAlerts(context.Background())
		require.ErrorIs(t, err, ErrNotConfigured)

		handler = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, err = c.ActiveAlerts(context.Background())
		require.ErrorIs(t, err, ErrHTTPStatus)

		handler = func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`null`))
		}
		_, err = c.ActiveAlerts(context.Background())
		require.ErrorIs(t, err, ErrInvalidResponse)
	})
}
