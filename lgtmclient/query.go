package lgtmclient

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// InstantSample represents a single sample returned by Prometheus /api/v1/query.
type InstantSample struct {
	Metric    map[string]string `json:"metric,omitempty"`
	Value     float64           `json:"value"`
	Timestamp time.Time         `json:"timestamp,omitzero"`
}

// LogEntry represents a single log line returned by Grafana Loki /loki/api/v1/query_range.
type LogEntry struct {
	Timestamp time.Time         `json:"timestamp,omitzero"`
	Line      string            `json:"line"`
	Labels    map[string]string `json:"labels,omitempty"`
}

// Alert represents one active firing alert returned by Alertmanager /api/v2/alerts.
type Alert struct {
	Name        string            `json:"name"`
	Severity    string            `json:"severity,omitempty"`
	State       string            `json:"state"`
	Summary     string            `json:"summary,omitempty"`
	StartsAt    time.Time         `json:"starts_at,omitzero"`
	EndsAt      time.Time         `json:"ends_at,omitzero"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type prometheusQueryEnvelope struct {
	Status    string `json:"status"`
	ErrorType string `json:"errorType"`
	Data      struct {
		ResultType string          `json:"resultType"`
		Result     json.RawMessage `json:"result"`
	} `json:"data"`
}

type prometheusVectorEntry struct {
	Metric map[string]string `json:"metric"`
	Value  []json.RawMessage `json:"value"`
}

type lokiRangeEnvelope struct {
	Status string `json:"status"`
	Data   struct {
		Result []struct {
			Stream map[string]string `json:"stream"`
			Values [][]string        `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

type alertmanagerAlert struct {
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	StartsAt    time.Time         `json:"startsAt"`
	EndsAt      time.Time         `json:"endsAt"`
	Status      struct {
		State string `json:"state"`
	} `json:"status"`
}

// QueryPrometheusInstant executes a PromQL instant query against Prometheus
// /api/v1/query with bounded JSON decoding and sanitized error reporting.
func (c *Client) QueryPrometheusInstant(ctx context.Context, promQL string) ([]InstantSample, error) {
	if err := c.ready(ctx); err != nil {
		return nil, err
	}
	if c.endpoints.Prometheus == "" {
		return nil, fmt.Errorf("%w: %s", ErrNotConfigured, ComponentPrometheus)
	}
	expr, err := validateQueryExpr(promQL)
	if err != nil {
		return nil, err
	}

	targetURL := c.endpoints.Prometheus + "/api/v1/query?query=" + url.QueryEscape(expr)
	var env prometheusQueryEnvelope
	if err := c.doGETJSON(ctx, ComponentPrometheus, targetURL, &env); err != nil {
		return nil, err
	}
	if env.Status != "success" {
		errType := sanitizeToken(env.ErrorType, 64)
		if errType == "" {
			errType = "unknown"
		}
		return nil, fmt.Errorf("%w: prometheus query error (%s)", ErrInvalidResponse, errType)
	}
	return decodePrometheusResult(env.Data.ResultType, env.Data.Result)
}

func decodePrometheusResult(resultType string, raw json.RawMessage) ([]InstantSample, error) {
	switch resultType {
	case "vector":
		var entries []prometheusVectorEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("%w: invalid prometheus vector result", ErrInvalidResponse)
		}
		out := make([]InstantSample, 0, len(entries))
		for _, entry := range entries {
			sample, keep, err := parsePrometheusSample(entry.Metric, entry.Value)
			if err != nil {
				return nil, err
			}
			if keep {
				out = append(out, sample)
			}
		}
		return out, nil
	case "scalar":
		var pair []json.RawMessage
		if err := json.Unmarshal(raw, &pair); err != nil {
			return nil, fmt.Errorf("%w: invalid prometheus scalar result", ErrInvalidResponse)
		}
		sample, keep, err := parsePrometheusSample(nil, pair)
		if err != nil {
			return nil, err
		}
		if !keep {
			return []InstantSample{}, nil
		}
		return []InstantSample{sample}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported prometheus result type %q", ErrInvalidResponse, sanitizeToken(resultType, 32))
	}
}

func parsePrometheusSample(metric map[string]string, pair []json.RawMessage) (InstantSample, bool, error) {
	if len(pair) < 2 {
		return InstantSample{}, false, fmt.Errorf("%w: prometheus sample missing tuple elements", ErrInvalidResponse)
	}
	ts, err := parseUnixSeconds(pair[0])
	if err != nil {
		return InstantSample{}, false, err
	}
	var rawVal string
	if err := json.Unmarshal(pair[1], &rawVal); err != nil {
		return InstantSample{}, false, fmt.Errorf("%w: prometheus sample value must be a string", ErrInvalidResponse)
	}
	v, finite, err := parsePromFloat(rawVal)
	if err != nil {
		return InstantSample{}, false, fmt.Errorf("%w: invalid prometheus sample value", ErrInvalidResponse)
	}
	if !finite {
		return InstantSample{}, false, nil
	}
	return InstantSample{
		Metric:    maps.Clone(metric),
		Value:     v,
		Timestamp: ts,
	}, true, nil
}

const (
	maxUnixSeconds = 253402300799.0 // 9999-12-31T23:59:59Z
	maxLokiUnixSec = int64(9_223_372_036)
)

func parseUnixSeconds(raw json.RawMessage) (time.Time, error) {
	var sec float64
	if err := json.Unmarshal(raw, &sec); err != nil || math.IsNaN(sec) || math.IsInf(sec, 0) || sec < 0 || sec > maxUnixSeconds {
		return time.Time{}, fmt.Errorf("%w: invalid prometheus sample timestamp", ErrInvalidResponse)
	}
	whole, frac := math.Modf(sec)
	return time.Unix(int64(whole), int64(math.Round(frac*1e9))).UTC(), nil
}

func lokiQueryWindow(now time.Time, since time.Duration) (startNS, endNS int64) {
	end := now.UTC()
	maxTime := time.Unix(maxLokiUnixSec, 0).UTC()
	epoch := time.Unix(0, 0).UTC()
	if end.After(maxTime) {
		end = maxTime
	} else if end.Before(epoch) {
		end = epoch
	}
	endNS = end.UnixNano()
	startNS = endNS - int64(since)
	if startNS < 0 || startNS > endNS {
		startNS = 0
	}
	return startNS, endNS
}

// QueryLokiLogs executes a LogQL range query against Grafana Loki
// /loki/api/v1/query_range and returns log entries sorted newest-first.
func (c *Client) QueryLokiLogs(ctx context.Context, logQL string, limit int, since time.Duration) ([]LogEntry, error) {
	if err := c.ready(ctx); err != nil {
		return nil, err
	}
	if c.endpoints.Loki == "" {
		return nil, fmt.Errorf("%w: %s", ErrNotConfigured, ComponentLoki)
	}
	expr, err := validateQueryExpr(logQL)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = DefaultLokiLimit
	} else if limit > MaxLokiLimit {
		limit = MaxLokiLimit
	}
	if since <= 0 {
		since = DefaultLokiSince
	}

	startNS, endNS := lokiQueryWindow(c.now(), since)
	targetURL := c.endpoints.Loki + "/loki/api/v1/query_range?query=" + url.QueryEscape(expr) +
		"&limit=" + strconv.Itoa(limit) +
		"&direction=backward&start=" + strconv.FormatInt(startNS, 10) +
		"&end=" + strconv.FormatInt(endNS, 10)

	var env lokiRangeEnvelope
	if err := c.doGETJSON(ctx, ComponentLoki, targetURL, &env); err != nil {
		return nil, err
	}
	if env.Status != "success" {
		return nil, fmt.Errorf("%w: loki query returned non-success status", ErrInvalidResponse)
	}

	entries := make([]LogEntry, 0, min(limit, 64))
	for _, stream := range env.Data.Result {
		for _, pair := range stream.Values {
			if len(pair) < 2 {
				continue
			}
			ns, parseErr := strconv.ParseInt(strings.TrimSpace(pair[0]), 10, 64)
			if parseErr != nil || ns < 0 {
				return nil, fmt.Errorf("%w: invalid loki entry timestamp", ErrInvalidResponse)
			}
			entries = append(entries, LogEntry{
				Timestamp: time.Unix(0, ns).UTC(),
				Line:      pair[1],
				Labels:    maps.Clone(stream.Stream),
			})
		}
	}
	slices.SortStableFunc(entries, func(a, b LogEntry) int {
		return b.Timestamp.Compare(a.Timestamp)
	})
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries, nil
}

// ActiveAlerts retrieves active alerts from Alertmanager /api/v2/alerts,
// filtering to active alerts sorted newest-first.
func (c *Client) ActiveAlerts(ctx context.Context) ([]Alert, error) {
	if err := c.ready(ctx); err != nil {
		return nil, err
	}
	if c.endpoints.Alertmanager == "" {
		return nil, fmt.Errorf("%w: %s", ErrNotConfigured, ComponentAlertmanager)
	}

	targetURL := c.endpoints.Alertmanager + "/api/v2/alerts?active=true&silenced=false&inhibited=false"
	var raw []alertmanagerAlert
	if err := c.doGETJSON(ctx, ComponentAlertmanager, targetURL, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("%w: alertmanager response must be a json array", ErrInvalidResponse)
	}

	alerts := make([]Alert, 0, len(raw))
	for _, item := range raw {
		state := strings.ToLower(strings.TrimSpace(item.Status.State))
		if state != "" && state != "active" {
			continue
		}
		if state == "" {
			state = "active"
		}
		startsAt := item.StartsAt
		if !startsAt.IsZero() {
			startsAt = startsAt.UTC()
		}
		endsAt := item.EndsAt
		if !endsAt.IsZero() {
			endsAt = endsAt.UTC()
		}
		alerts = append(alerts, Alert{
			Name:        firstNonEmpty(item.Labels["alertname"], "alert"),
			Severity:    firstNonEmpty(item.Labels["severity"], "warning"),
			State:       state,
			Summary:     firstNonEmpty(item.Annotations["summary"], item.Annotations["description"]),
			StartsAt:    startsAt,
			EndsAt:      endsAt,
			Labels:      maps.Clone(item.Labels),
			Annotations: maps.Clone(item.Annotations),
		})
	}
	slices.SortStableFunc(alerts, func(a, b Alert) int {
		if c := b.StartsAt.Compare(a.StartsAt); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return alerts, nil
}

func validateQueryExpr(expr string) (string, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return "", fmt.Errorf("%w: expression must not be empty", ErrInvalidQuery)
	}
	if len(trimmed) > maxQueryLength {
		return "", fmt.Errorf("%w: expression exceeds %d bytes", ErrInvalidQuery, maxQueryLength)
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf("%w: expression must not contain NUL bytes", ErrInvalidQuery)
	}
	return trimmed, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
