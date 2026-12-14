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
	"strings"
	"time"
)

const (
	defaultResendBaseURL    = "https://api.resend.com"
	defaultResendTimeout    = 15 * time.Second
	maxResendErrorBodyBytes = 1024
	maxResendDrainBytes     = 4096
)

var (
	// ErrResendAPIKeyMissing is returned when ResendConfig.APIKey is empty.
	ErrResendAPIKeyMissing = errors.New("notifications: resend api key is required")
	// ErrResendFromEmailMissing is returned when ResendConfig.FromEmail is empty.
	ErrResendFromEmailMissing = errors.New("notifications: resend from email is required")
	// ErrResendSubjectMissing is returned when Message.Title (email subject) is empty.
	ErrResendSubjectMissing = errors.New("notifications: resend subject is required")
)

// ResendConfig configures the Resend HTTP API transactional email sender.
type ResendConfig struct {
	APIKey     string
	FromEmail  string
	FromName   string
	BaseURL    string        // defaults to "https://api.resend.com"
	HTTPClient *http.Client  // optional custom client; if nil, uses Timeout (default 15s)
	Timeout    time.Duration // applied when HTTPClient is nil (default 15s)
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

	cfg.FromEmail = strings.TrimSpace(sanitizeCRLF(cfg.FromEmail))
	if cfg.FromEmail == "" {
		return nil, ErrResendFromEmailMissing
	}

	cfg.FromName = strings.TrimSpace(sanitizeCRLF(cfg.FromName))
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultResendBaseURL
	}

	if cfg.HTTPClient == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultResendTimeout
		}
		cfg.HTTPClient = &http.Client{Timeout: timeout}
	}

	return &ResendSender{cfg: cfg}, nil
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
	Attachments []resendAttachment `json:"attachments,omitempty"`
}

func buildResendPayload(msg Message, fromName, fromEmail string) (resendSendEmailRequest, error) {
	toRecipients := make([]string, 0, len(msg.Recipients))
	for _, r := range msg.Recipients {
		clean := strings.TrimSpace(sanitizeCRLF(r))
		if clean != "" {
			toRecipients = append(toRecipients, clean)
		}
	}
	if len(toRecipients) == 0 {
		return resendSendEmailRequest{}, ErrEmptyRecipients
	}

	subject := strings.TrimSpace(sanitizeCRLF(msg.Title))
	if subject == "" {
		return resendSendEmailRequest{}, ErrResendSubjectMissing
	}

	from := fromEmail
	if fromName != "" {
		from = fmt.Sprintf("%s <%s>", fromName, fromEmail)
	}

	htmlBody := msg.HTMLBody
	var replyTo string
	if msg.Metadata != nil {
		if htmlBody == "" {
			htmlBody = msg.Metadata["html"]
		}
		replyTo = strings.TrimSpace(sanitizeCRLF(msg.Metadata["reply_to"]))
	}

	reqPayload := resendSendEmailRequest{
		From:    from,
		To:      toRecipients,
		Subject: subject,
		Text:    msg.Body,
		HTML:    htmlBody,
		ReplyTo: replyTo,
	}

	if len(msg.Attachments) > 0 {
		reqPayload.Attachments = make([]resendAttachment, 0, len(msg.Attachments))
		for _, att := range msg.Attachments {
			reqPayload.Attachments = append(reqPayload.Attachments, resendAttachment{
				Filename: sanitizeCRLF(att.Filename),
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

// Send dispatches msg via the Resend POST /emails HTTP API.
//
// Mapping from Message fields:
//   - Message.Recipients -> JSON "to" (required, non-empty)
//   - Message.Title      -> JSON "subject" (required, non-empty)
//   - Message.Body       -> JSON "text"
//   - Message.HTMLBody or Message.Metadata["html"] -> JSON "html"
//   - Message.Metadata["reply_to"] -> JSON "reply_to"
//   - Message.Metadata["idempotency_key"] -> HTTP "Idempotency-Key" header
//   - Message.Attachments -> JSON "attachments" (base64-encoded)
func (s *ResendSender) Send(ctx context.Context, msg Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	reqPayload, err := buildResendPayload(msg, s.cfg.FromName, s.cfg.FromEmail)
	if err != nil {
		return err
	}

	data, _ := json.Marshal(reqPayload)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpointURL(), bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("notifications: failed to create resend request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+s.cfg.APIKey)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if msg.Metadata != nil {
		if idemKey := strings.TrimSpace(sanitizeCRLF(msg.Metadata["idempotency_key"])); idemKey != "" {
			httpReq.Header.Set("Idempotency-Key", idemKey)
		}
	}

	resp, err := s.cfg.HTTPClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("notifications: failed to send resend email: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		snippetBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxResendErrorBodyBytes))
		snippet := strings.TrimSpace(strings.ReplaceAll(string(snippetBytes), s.cfg.APIKey, "[REDACTED]"))
		return fmt.Errorf("notifications: resend api error (status %d): %s", resp.StatusCode, snippet)
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResendDrainBytes))
	return nil
}
