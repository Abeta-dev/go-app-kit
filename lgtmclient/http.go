package lgtmclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/abeta-dev/go-libs/urlguard"
)

func (c *Client) errorDrainLimit() int64 {
	return min(c.maxResponseBytes, int64(maxProbeDrainBytes))
}

func (c *Client) applyHeaders(req *http.Request) {
	for k, vals := range c.headers {
		req.Header[k] = slices.Clone(vals)
	}
}

func drainBounded(r io.Reader, limit int64) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r, limit))
}

func (c *Client) doGET(ctx context.Context, component, targetURL string) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, c.httpMethod, targetURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("lgtmclient: create %s request: invalid request", component)
	}
	c.applyHeaders(req)
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json, text/plain;q=0.9, */*;q=0.1")
	}

	resp, err := c.httpClient.Do(req) //nolint:gosec // targetURL and dialer are validated by urlguard
	if err != nil {
		if resp != nil && resp.Body != nil {
			drainBounded(resp.Body, c.errorDrainLimit())
			_ = resp.Body.Close()
		}
		return nil, classifyTransportErr(ctx, component, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		drainBounded(resp.Body, c.errorDrainLimit())
		return nil, fmt.Errorf("%w: %s returned HTTP %d", ErrHTTPStatus, component, resp.StatusCode)
	}

	body, err := readBounded(resp.Body, c.maxResponseBytes)
	if err != nil {
		if errors.Is(err, ErrResponseTooLarge) {
			return nil, fmt.Errorf("%w: %s response exceeded %d bytes", ErrResponseTooLarge, component, c.maxResponseBytes)
		}
		return nil, classifyTransportErr(ctx, component, err)
	}
	return body, nil
}

func (c *Client) doGETJSON(ctx context.Context, component, targetURL string, dst any) error {
	body, err := c.doGET(ctx, component, targetURL)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("%w: decode %s json failed", ErrInvalidResponse, component)
	}
	return nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrResponseTooLarge
	}
	return data, nil
}

func classifyTransportErr(ctx context.Context, component string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	for _, sentinel := range urlGuardSentinels {
		if errors.Is(err, sentinel) {
			return fmt.Errorf("%w (%s): %w", ErrInvalidEndpoint, component, sentinel)
		}
	}
	if isTimeoutErr(err) {
		return fmt.Errorf("lgtmclient: %s request timed out: %w", component, context.DeadlineExceeded)
	}
	return fmt.Errorf("lgtmclient: %s request failed", component)
}

func classifyProbeErr(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if isTimeoutErr(err) {
		return "timeout"
	}
	if errors.Is(err, urlguard.ErrTooManyRedirects) {
		return "redirect blocked"
	}
	if errors.Is(err, urlguard.ErrBlockedIP) ||
		errors.Is(err, urlguard.ErrHostNotAllowed) ||
		errors.Is(err, urlguard.ErrSchemeNotAllowed) ||
		errors.Is(err, urlguard.ErrUserInfoNotAllowed) {
		return "endpoint blocked"
	}
	return "unreachable"
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func sanitizeToken(raw string, maxRunes int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || maxRunes <= 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(min(len(trimmed), maxRunes))
	count := 0
	for trimmed != "" && count < maxRunes {
		r, size := utf8.DecodeRuneInString(trimmed)
		trimmed = trimmed[size:]
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			continue
		}
		sb.WriteRune(r)
		count++
	}
	return strings.TrimSpace(sb.String())
}

func parseFiniteFloat(raw string) (float64, bool) {
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

func parsePromFloat(raw string) (val float64, finite bool, err error) {
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil {
		return 0, false, err
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false, nil
	}
	return v, true, nil
}

func round2(v float64) float64 {
	return math.Round(v*100.0) / 100.0
}

func clampPercent(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	if v >= 100 {
		return 100
	}
	return round2(v)
}
