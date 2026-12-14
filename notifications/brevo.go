package notifications

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var (
	// ErrBrevoAPIKeyMissing is returned when Brevo API key is not provided or set in environment.
	ErrBrevoAPIKeyMissing = errors.New("brevo api key is required")
	// ErrBrevoSenderMissing is returned when Brevo sender email is not provided or set in environment.
	ErrBrevoSenderMissing = errors.New("brevo sender email is required")
)

// BrevoConfig configures the Brevo transactional email sender.
type BrevoConfig struct {
	APIKey      string
	SenderName  string
	SenderEmail string
	BaseURL     string // defaults to "https://api.brevo.com/v3"
	HTTPClient  *http.Client
}

type brevoSender struct {
	cfg BrevoConfig
}

// NewBrevoSender creates a Brevo API v3 transactional email sender.
func NewBrevoSender(cfg BrevoConfig) (Sender, error) {
	if cfg.APIKey == "" {
		cfg.APIKey = os.Getenv("BREVO_API_KEY")
	}
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	if cfg.APIKey == "" {
		return nil, ErrBrevoAPIKeyMissing
	}
	if hasASCIIControl(cfg.APIKey) {
		return nil, errors.New("notifications: brevo api key contains invalid characters")
	}

	if cfg.SenderEmail == "" {
		cfg.SenderEmail = os.Getenv("BREVO_SENDER_EMAIL")
	}
	cfg.SenderEmail = strings.TrimSpace(sanitizeControlChars(cfg.SenderEmail))
	if cfg.SenderEmail == "" {
		return nil, ErrBrevoSenderMissing
	}

	if cfg.SenderName == "" {
		cfg.SenderName = os.Getenv("BREVO_SENDER_NAME")
	}
	cfg.SenderName = strings.TrimSpace(sanitizeControlChars(cfg.SenderName))
	if cfg.SenderName == "" {
		cfg.SenderName = "Notifications"
	}

	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://api.brevo.com/v3"
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")

	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newNoRedirectHTTPClient(15 * time.Second)
	}

	return &brevoSender{cfg: cfg}, nil
}

func (s *brevoSender) Channel() Channel {
	return ChannelEmail
}

type brevoEmailRecipient struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

type brevoEmailSender struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email"`
}

type brevoAttachment struct {
	Name    string `json:"name"`
	Content string `json:"content"` // Base64 encoded string
}

type brevoSendEmailRequest struct {
	Sender      brevoEmailSender      `json:"sender"`
	To          []brevoEmailRecipient `json:"to"`
	Subject     string                `json:"subject"`
	HTMLContent string                `json:"htmlContent,omitempty"`
	TextContent string                `json:"textContent,omitempty"`
	Attachment  []brevoAttachment     `json:"attachment,omitempty"`
}

func buildBrevoPayload(msg Message, senderName, senderEmail string) (brevoSendEmailRequest, error) {
	if len(msg.Recipients) == 0 {
		return brevoSendEmailRequest{}, ErrEmptyRecipients
	}

	toRecipients := make([]brevoEmailRecipient, 0, len(msg.Recipients))
	for _, r := range msg.Recipients {
		clean := strings.TrimSpace(sanitizeControlChars(r))
		if clean != "" {
			toRecipients = append(toRecipients, brevoEmailRecipient{Email: clean})
		}
	}
	if len(toRecipients) == 0 {
		return brevoSendEmailRequest{}, ErrEmptyRecipients
	}

	htmlContent := msg.HTMLBody
	textContent := msg.Body
	if htmlContent == "" && textContent != "" {
		normalized := strings.ReplaceAll(strings.ReplaceAll(textContent, "\r\n", "\n"), "\r", "\n")
		htmlContent = fmt.Sprintf("<div>%s</div>", strings.ReplaceAll(html.EscapeString(normalized), "\n", "<br/>"))
	}
	if textContent == "" && htmlContent != "" {
		textContent = htmlContent
	}

	reqPayload := brevoSendEmailRequest{
		Sender: brevoEmailSender{
			Name:  senderName,
			Email: senderEmail,
		},
		To:          toRecipients,
		Subject:     strings.TrimSpace(sanitizeControlChars(msg.Title)),
		HTMLContent: htmlContent,
		TextContent: textContent,
	}

	if len(msg.Attachments) > 0 {
		reqPayload.Attachment = make([]brevoAttachment, 0, len(msg.Attachments))
		for _, att := range msg.Attachments {
			reqPayload.Attachment = append(reqPayload.Attachment, brevoAttachment{
				Name:    strings.TrimSpace(sanitizeControlChars(att.Filename)),
				Content: base64.StdEncoding.EncodeToString(att.Data),
			})
		}
	}

	return reqPayload, nil
}

func (s *brevoSender) Send(ctx context.Context, msg Message) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	reqPayload, err := buildBrevoPayload(msg, s.cfg.SenderName, s.cfg.SenderEmail)
	if err != nil {
		return err
	}

	data, _ := json.Marshal(reqPayload)

	endpoint := fmt.Sprintf("%s/smtp/email", s.cfg.BaseURL)
	httpReq, err := newValidatedPostRequest(ctx, endpoint, false, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("failed to create http request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("api-key", s.cfg.APIKey)

	resp, err := s.cfg.HTTPClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("failed to send brevo email: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("brevo api error (status %d): %s", resp.StatusCode, readBoundedErrorBody(resp.Body, s.cfg.APIKey))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseBytes))

	return nil
}
