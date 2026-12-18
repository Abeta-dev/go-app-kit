package notifications

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/abeta-dev/go-libs/urlguard"
)

// HTTPClient represents a minimal HTTP client interface to allow mock testing.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// SlackConfig configures the Slack incoming webhook adapter.
type SlackConfig struct {
	WebhookURL      string
	Username        string
	IconEmoji       string
	HTTPClient      HTTPClient
	URLGuardOptions []urlguard.Option // optional overrides for go-libs/urlguard SSRF validation & SafeDialContext (e.g. local tests)
}

type slackSender struct {
	cfg SlackConfig
}

// NewSlackSender creates an SSRF-guarded Slack notification sender.
func NewSlackSender(cfg SlackConfig) Sender {
	cfg.URLGuardOptions = slices.Clone(cfg.URLGuardOptions)
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newSSRFGuardedHTTPClient(10*time.Second, cfg.URLGuardOptions...)
	}
	return &slackSender{cfg: cfg}
}

func (s *slackSender) Channel() Channel {
	return ChannelSlack
}

type slackField struct {
	Title string `json:"title"`
	Value string `json:"value"`
	Short bool   `json:"short"`
}

type slackAttachment struct {
	Color  string       `json:"color"`
	Title  string       `json:"title"`
	Text   string       `json:"text"`
	Fields []slackField `json:"fields,omitempty"`
	Footer string       `json:"footer"`
	Ts     int64        `json:"ts"`
}

type slackPayload struct {
	Username    string            `json:"username,omitempty"`
	IconEmoji   string            `json:"icon_emoji,omitempty"`
	Text        string            `json:"text"`
	Attachments []slackAttachment `json:"attachments"`
}

func slackPriorityColor(p Priority) string {
	switch p {
	case PriorityCritical:
		return "#ef4444" // red
	case PriorityHigh:
		return "#f97316" // orange
	case PriorityLow:
		return "#10b981" // green
	default:
		return "#3b82f6" // default blue
	}
}

func (s *slackSender) buildPayload(msg Message) []byte {
	fields := make([]slackField, 0, 1+len(msg.Metadata))
	fields = append(fields, slackField{Title: "Priority", Value: string(msg.Priority), Short: true})
	for _, k := range slices.Sorted(maps.Keys(msg.Metadata)) {
		fields = append(fields, slackField{Title: k, Value: msg.Metadata[k], Short: true})
	}

	payload := slackPayload{
		Username:  s.cfg.Username,
		IconEmoji: s.cfg.IconEmoji,
		Text:      fmt.Sprintf("*%s*\n%s", msg.Title, msg.Body),
		Attachments: []slackAttachment{
			{
				Color:  slackPriorityColor(msg.Priority),
				Title:  msg.Title,
				Text:   msg.Body,
				Fields: fields,
				Footer: "go-app-kit Notification Engine",
				Ts:     msg.CreatedAt.Unix(),
			},
		},
	}

	data, _ := json.Marshal(payload)
	return data
}

func (s *slackSender) Send(ctx context.Context, msg Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.cfg.WebhookURL == "" {
		return fmt.Errorf("slack webhook URL cannot be empty")
	}

	data := s.buildPayload(msg)

	req, err := newGuardedPostRequest(ctx, s.cfg.WebhookURL, bytes.NewReader(data), s.cfg.URLGuardOptions...)
	if err != nil {
		return fmt.Errorf("failed to create http request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("slack webhook post failed: %s", redactSecrets(err.Error(), s.cfg.WebhookURL))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("slack webhook returned status %d: %s", resp.StatusCode, readBoundedErrorBody(resp.Body, s.cfg.WebhookURL))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseBytes))

	return nil
}
