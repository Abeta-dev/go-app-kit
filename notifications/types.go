package notifications

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/abeta-dev/go-libs/urlguard"
)

// Channel identifies a communication medium.
type Channel string

// Supported delivery channels.
const (
	ChannelEmail    Channel = "EMAIL"
	ChannelSlack    Channel = "SLACK"
	ChannelWebhook  Channel = "WEBHOOK"
	ChannelInApp    Channel = "IN_APP"
	ChannelWhatsApp Channel = "WHATSAPP"
	ChannelSMS      Channel = "SMS"
	ChannelPush     Channel = "PUSH"
)

// Priority defines the urgency of a notification.
type Priority string

// Priority levels.
const (
	PriorityLow      Priority = "LOW"
	PriorityNormal   Priority = "NORMAL"
	PriorityHigh     Priority = "HIGH"
	PriorityCritical Priority = "CRITICAL"
)

// Attachment represents a file or document to be delivered alongside the message.
type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// Message encapsulates the notification payload and dispatch directives.
type Message struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Body        string            `json:"body"`
	HTMLBody    string            `json:"html_body,omitempty"`
	Priority    Priority          `json:"priority"`
	Channels    []Channel         `json:"channels"`
	Recipients  []string          `json:"recipients"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Attachments []Attachment      `json:"-"`
	CreatedAt   time.Time         `json:"created_at"`
}

const (
	maxErrorResponseBytes = 1 << 20
	maxErrorSnippetBytes  = 4096
)

func newNoRedirectHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newSSRFGuardedHTTPClient(timeout time.Duration, opts ...urlguard.Option) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: urlguard.SafeDialContext(&net.Dialer{Timeout: timeout}, opts...),
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newGuardedPostRequest(ctx context.Context, rawURL string, body io.Reader, opts ...urlguard.Option) (*http.Request, error) {
	parsed, err := urlguard.Validate(rawURL, opts...)
	if err != nil {
		return nil, err
	}
	return http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), body)
}

func validateHTTPURL(raw string, allowQuery bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasASCIIControl(trimmed) {
		return errors.New("notifications: invalid HTTP URL")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("notifications: invalid HTTP URL")
	}
	if !allowQuery && parsed.RawQuery != "" {
		return errors.New("notifications: invalid HTTP URL")
	}
	return nil
}

func newValidatedPostRequest(ctx context.Context, rawURL string, allowQuery bool, body io.Reader) (*http.Request, error) {
	if err := validateHTTPURL(rawURL, allowQuery); err != nil {
		return nil, err
	}
	return http.NewRequestWithContext(ctx, http.MethodPost, rawURL, body)
}

func redactSecrets(text string, secrets ...string) string {
	redacted := text
	for _, secret := range secrets {
		if secret != "" {
			redacted = strings.ReplaceAll(redacted, secret, "[REDACTED]")
		}
	}
	return redacted
}

func readBoundedErrorBody(r io.Reader, secrets ...string) string {
	snippetBytes, _ := io.ReadAll(io.LimitReader(r, maxErrorSnippetBytes))
	_, _ = io.Copy(io.Discard, io.LimitReader(r, maxErrorResponseBytes-int64(len(snippetBytes))))
	return strings.TrimSpace(redactSecrets(string(snippetBytes), secrets...))
}

func normalizePhoneRecipient(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "+"))
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) < 7 || len(trimmed) > 15 {
		return "", fmt.Errorf("notifications: invalid phone recipient %q", raw)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			return "", fmt.Errorf("notifications: invalid phone recipient %q", raw)
		}
	}
	return trimmed, nil
}

func validatePathSegment(seg string) error {
	if seg == "." || seg == ".." || hasASCIIControl(seg) || strings.ContainsAny(seg, "/\\?# \t") {
		return errors.New("notifications: invalid path segment")
	}
	return nil
}

// Sender is the interface implemented by each channel adapter (Email, Slack, Webhook, etc.).
type Sender interface {
	Channel() Channel
	Send(ctx context.Context, msg Message) error
}
