// SPDX-License-Identifier: MIT

package notifications

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	defaultResendBaseURL    = "https://api.resend.com"
	defaultResendTimeout    = 15 * time.Second
	maxResendErrorBodyBytes = 4096
	maxResendDrainBytes     = 4096
	maxResendRetryAfter     = 24 * time.Hour
)

var (
	// ErrResendAPIKeyMissing is returned when ResendConfig.APIKey is empty.
	ErrResendAPIKeyMissing = errors.New("notifications: resend api key is required")
	// ErrResendInvalidAPIKey is returned when ResendConfig.APIKey contains control characters.
	ErrResendInvalidAPIKey = errors.New("notifications: resend api key contains invalid characters")
	// ErrResendFromEmailMissing is returned when ResendConfig.FromEmail is empty.
	ErrResendFromEmailMissing = errors.New("notifications: resend from email is required")
	// ErrResendSubjectMissing is returned when Message.Title (email subject) is empty.
	ErrResendSubjectMissing = errors.New("notifications: resend subject is required")
	// ErrResendInvalidBaseURL is returned when ResendConfig.BaseURL is not a valid HTTP/HTTPS origin.
	ErrResendInvalidBaseURL = errors.New("notifications: resend base url is invalid")
	// ErrResendInvalidTags is returned when Message.Metadata["tags"] is not a valid JSON array of ResendTag.
	ErrResendInvalidTags = errors.New("notifications: resend tags metadata is invalid")
)

// ProviderError represents a structured HTTP API error from an upstream notification
// provider without leaking raw HTTP response bodies (which may contain recipient PII
// or credentials) into error strings or logs.
type ProviderError struct {
	Provider   string
	StatusCode int
	Code       string
	Retryable  bool
	RetryAfter time.Duration
}

// Error returns a sanitized, PII-free error description containing provider name,
// HTTP status code, and safe machine-readable error code when available.
func (e *ProviderError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("notifications: %s api error (status %d, code %s)", e.Provider, e.StatusCode, e.Code)
	}
	return fmt.Sprintf("notifications: %s api error (status %d)", e.Provider, e.StatusCode)
}

func isRetryableHTTPStatus(statusCode int) bool {
	return statusCode == http.StatusTooManyRequests ||
		statusCode == http.StatusRequestTimeout ||
		statusCode >= http.StatusInternalServerError
}

func parseRetryAfterHeader(raw string, now time.Time) time.Duration {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(clean, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		maxSecs := int64(maxResendRetryAfter / time.Second)
		if secs > maxSecs {
			return maxResendRetryAfter
		}
		return time.Duration(secs) * time.Second
	}
	if ts, err := http.ParseTime(clean); err == nil {
		delta := ts.Sub(now)
		if delta <= 0 {
			return 0
		}
		if delta > maxResendRetryAfter {
			return maxResendRetryAfter
		}
		return delta
	}
	return 0
}

func isSafeErrorCodeByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
}

func parseResendErrorCode(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var payload struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	trimmed := strings.TrimSpace(payload.Name)
	if trimmed == "" || len(trimmed) > 64 {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		if !isSafeErrorCodeByte(trimmed[i]) {
			return ""
		}
	}
	return trimmed
}

// ResendTag represents a key-value tag sent with a Resend transactional email.
type ResendTag struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ResendSendResult holds the provider-assigned identifier returned by Resend POST /emails.
type ResendSendResult struct {
	ID string `json:"id"`
}

// ResendConfig configures the Resend HTTP API transactional email sender.
type ResendConfig struct {
	APIKey      string
	FromEmail   string
	FromName    string
	BaseURL     string                                                       // defaults to "https://api.resend.com"
	HTTPClient  *http.Client                                                 // optional custom client; if nil, uses Timeout (default 15s)
	Timeout     time.Duration                                                // applied when HTTPClient is nil (default 15s)
	DefaultTags []ResendTag                                                  // optional default tags attached to every email
	OnSent      func(ctx context.Context, msg Message, res ResendSendResult) // optional callback invoked with provider message ID
}

// ResendSender delivers transactional email messages via the Resend HTTP API
// using only the Go standard library net/http client.
type ResendSender struct {
	cfg ResendConfig
}

var _ Sender = (*ResendSender)(nil)

// NewResendSender validates cfg and constructs a Resend HTTP API email sender.
func NewResendSender(cfg ResendConfig) (*ResendSender, error) {
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	if cfg.APIKey == "" {
		return nil, ErrResendAPIKeyMissing
	}
	if hasASCIIControl(cfg.APIKey) {
		return nil, ErrResendInvalidAPIKey
	}

	cfg.FromEmail = strings.TrimSpace(sanitizeControlChars(cfg.FromEmail))
	if cfg.FromEmail == "" {
		return nil, ErrResendFromEmailMissing
	}

	cfg.FromName = strings.TrimSpace(sanitizeResendDisplayName(cfg.FromName))
	validatedBaseURL, err := validateResendBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	cfg.BaseURL = validatedBaseURL

	if len(cfg.DefaultTags) > 0 {
		cfg.DefaultTags = append([]ResendTag(nil), cfg.DefaultTags...)
	}

	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if cfg.HTTPClient == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultResendTimeout
		}
		cfg.HTTPClient = &http.Client{
			Timeout:       timeout,
			CheckRedirect: noRedirect,
		}
	} else {
		clonedClient := *cfg.HTTPClient
		if clonedClient.CheckRedirect == nil {
			clonedClient.CheckRedirect = noRedirect
		}
		cfg.HTTPClient = &clonedClient
	}

	return &ResendSender{cfg: cfg}, nil
}

func hasASCIIControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func sanitizeControlChars(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizeResendDisplayName(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' || r == '"' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func validateResendBaseURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return defaultResendBaseURL, nil
	}
	if hasASCIIControl(trimmed) {
		return "", ErrResendInvalidBaseURL
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", ErrResendInvalidBaseURL
	}
	return trimmed, nil
}

// Channel returns ChannelEmail so ResendSender can be registered directly with Broker.
func (s *ResendSender) Channel() Channel {
	return ChannelEmail
}

type resendAttachment struct {
	Filename string `json:"filename"`
	Content  string `json:"content"`
}

type resendSendEmailRequest struct {
	From        string             `json:"from"`
	To          []string           `json:"to"`
	Subject     string             `json:"subject"`
	Text        string             `json:"text,omitempty"`
	HTML        string             `json:"html,omitempty"`
	ReplyTo     string             `json:"reply_to,omitempty"`
	Tags        []ResendTag        `json:"tags,omitempty"`
	Attachments []resendAttachment `json:"attachments,omitempty"`
}

func resolveResendTags(defaultTags []ResendTag, metadata map[string]string) ([]ResendTag, error) {
	var collected []ResendTag
	collected = append(collected, defaultTags...)

	if rawTags := strings.TrimSpace(metadata["tags"]); rawTags != "" {
		var parsed []ResendTag
		if err := json.Unmarshal([]byte(rawTags), &parsed); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrResendInvalidTags, err)
		}
		collected = append(collected, parsed...)
	}

	if len(metadata) > 0 {
		var metaKeys []string
		for k := range metadata {
			if strings.HasPrefix(k, "tag:") {
				metaKeys = append(metaKeys, k)
			}
		}
		slices.Sort(metaKeys)
		for _, k := range metaKeys {
			collected = append(collected, ResendTag{
				Name:  strings.TrimPrefix(k, "tag:"),
				Value: metadata[k],
			})
		}
	}

	if len(collected) == 0 {
		return nil, nil
	}

	out := make([]ResendTag, 0, len(collected))
	idxByName := make(map[string]int, len(collected))
	for _, tag := range collected {
		name := strings.TrimSpace(sanitizeControlChars(tag.Name))
		val := strings.TrimSpace(sanitizeControlChars(tag.Value))
		if name == "" || val == "" {
			continue
		}
		if idx, exists := idxByName[name]; exists {
			out[idx].Value = val
			continue
		}
		idxByName[name] = len(out)
		out = append(out, ResendTag{Name: name, Value: val})
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func buildResendPayload(msg Message, fromName, fromEmail string, defaultTags []ResendTag) (resendSendEmailRequest, error) {
	toRecipients := make([]string, 0, len(msg.Recipients))
	for _, r := range msg.Recipients {
		clean := strings.TrimSpace(sanitizeControlChars(r))
		if clean != "" {
			toRecipients = append(toRecipients, clean)
		}
	}
	if len(toRecipients) == 0 {
		return resendSendEmailRequest{}, ErrEmptyRecipients
	}

	subject := strings.TrimSpace(sanitizeControlChars(msg.Title))
	if subject == "" {
		return resendSendEmailRequest{}, ErrResendSubjectMissing
	}

	tags, err := resolveResendTags(defaultTags, msg.Metadata)
	if err != nil {
		return resendSendEmailRequest{}, err
	}

	from := fromEmail
	if fromName != "" {
		from = (&mail.Address{Name: fromName, Address: fromEmail}).String()
	}

	htmlBody := msg.HTMLBody
	var replyTo string
	if msg.Metadata != nil {
		if htmlBody == "" {
			htmlBody = msg.Metadata["html"]
		}
		replyTo = strings.TrimSpace(sanitizeControlChars(msg.Metadata["reply_to"]))
	}

	reqPayload := resendSendEmailRequest{
		From:    from,
		To:      toRecipients,
		Subject: subject,
		Text:    msg.Body,
		HTML:    htmlBody,
		ReplyTo: replyTo,
		Tags:    tags,
	}

	if len(msg.Attachments) > 0 {
		reqPayload.Attachments = make([]resendAttachment, 0, len(msg.Attachments))
		for _, att := range msg.Attachments {
			reqPayload.Attachments = append(reqPayload.Attachments, resendAttachment{
				Filename: strings.TrimSpace(sanitizeControlChars(att.Filename)),
				Content:  base64.StdEncoding.EncodeToString(att.Data),
			})
		}
	}

	return reqPayload, nil
}

func (s *ResendSender) endpointURL() string {
	if strings.HasSuffix(s.cfg.BaseURL, "/emails") {
		return s.cfg.BaseURL
	}
	return s.cfg.BaseURL + "/emails"
}

// Send dispatches msg via the Resend POST /emails HTTP API, satisfying Sender.
// To inspect the Resend-assigned message ID directly, call SendWithResult or configure ResendConfig.OnSent.
func (s *ResendSender) Send(ctx context.Context, msg Message) error {
	_, err := s.SendWithResult(ctx, msg)
	return err
}

// SendWithResult dispatches msg via the Resend POST /emails HTTP API and returns
// the parsed provider message ID in ResendSendResult.
//
// Mapping from Message fields:
//   - Message.Recipients -> JSON "to" (required, non-empty)
//   - Message.Title      -> JSON "subject" (required, non-empty)
//   - Message.Body       -> JSON "text"
//   - Message.HTMLBody or Message.Metadata["html"] -> JSON "html"
//   - Message.Metadata["reply_to"] -> JSON "reply_to"
//   - Message.Metadata["idempotency_key"] -> HTTP "Idempotency-Key" header
//   - ResendConfig.DefaultTags + Message.Metadata["tags"] / Metadata["tag:<name>"] -> JSON "tags"
//   - Message.Attachments -> JSON "attachments" (base64-encoded)
//
// On non-2xx HTTP responses, SendWithResult returns a structured *ProviderError without
// leaking raw HTTP response bodies (which may contain recipient PII) into the error string.
func (s *ResendSender) SendWithResult(ctx context.Context, msg Message) (ResendSendResult, error) {
	if err := ctx.Err(); err != nil {
		return ResendSendResult{}, err
	}

	reqPayload, err := buildResendPayload(msg, s.cfg.FromName, s.cfg.FromEmail, s.cfg.DefaultTags)
	if err != nil {
		return ResendSendResult{}, err
	}

	data, _ := json.Marshal(reqPayload)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpointURL(), bytes.NewReader(data))
	if err != nil {
		return ResendSendResult{}, fmt.Errorf("notifications: failed to create resend request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+s.cfg.APIKey)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if msg.Metadata != nil {
		if idemKey := strings.TrimSpace(sanitizeControlChars(msg.Metadata["idempotency_key"])); idemKey != "" {
			httpReq.Header.Set("Idempotency-Key", idemKey)
		}
	}

	resp, err := s.cfg.HTTPClient.Do(httpReq)
	if err != nil {
		return ResendSendResult{}, fmt.Errorf("notifications: failed to send resend email: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResendErrorBodyBytes))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResendDrainBytes))
		return ResendSendResult{}, &ProviderError{
			Provider:   "resend",
			StatusCode: resp.StatusCode,
			Code:       parseResendErrorCode(errBody),
			Retryable:  isRetryableHTTPStatus(resp.StatusCode),
			RetryAfter: parseRetryAfterHeader(resp.Header.Get("Retry-After"), time.Now().UTC()),
		}
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResendDrainBytes))
	if err != nil {
		return ResendSendResult{}, fmt.Errorf("notifications: failed to read resend response: %w", err)
	}
	var parsed ResendSendResult
	if len(respBody) > 0 {
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			return ResendSendResult{}, fmt.Errorf("notifications: failed to decode resend response: %w", err)
		}
		parsed.ID = strings.TrimSpace(sanitizeControlChars(parsed.ID))
	}
	if s.cfg.OnSent != nil {
		s.cfg.OnSent(ctx, msg, parsed)
	}
	return parsed, nil
}
