// SPDX-License-Identifier: MIT

package notifications

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

var (
	// ErrSMSConfigMissing is returned when required SMS gateway configurations are absent.
	ErrSMSConfigMissing = errors.New("sms sender requires endpoint and api key")
)

// SMSConfig configures the transactional SMS gateway adapter (compatible with Indian DLT gateways).
type SMSConfig struct {
	EntityID    string // Principal Entity ID for DLT compliance
	TemplateID  string // Approved DLT Content Template ID
	SenderID    string // Approved header/sender ID (e.g. 6-character alphabetic)
	APIKey      string
	Endpoint    string // HTTP gateway URL (e.g. https://api.sms-gateway.com/send)
	HTTPClient  *http.Client
	IsSimulated bool // If true, logs delivery without making external HTTP calls
}

type smsSender struct {
	cfg SMSConfig
}

// NewSMSSender creates a new Sender for delivering transactional SMS notifications.
func NewSMSSender(cfg SMSConfig) (Sender, error) {
	if cfg.APIKey == "" {
		cfg.APIKey = os.Getenv("SMS_API_KEY")
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = os.Getenv("SMS_GATEWAY_URL")
	}

	if !cfg.IsSimulated {
		if cfg.APIKey == "" || cfg.Endpoint == "" {
			return nil, ErrSMSConfigMissing
		}
	}

	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newNoRedirectHTTPClient(10 * time.Second)
	}

	return &smsSender{cfg: cfg}, nil
}

func (s *smsSender) Channel() Channel {
	return ChannelSMS
}

func (s *smsSender) sendOne(ctx context.Context, cleanPhone string, msg Message) error {
	params := url.Values{}
	params.Set("apikey", s.cfg.APIKey)
	params.Set("sender", s.cfg.SenderID)
	params.Set("numbers", cleanPhone)
	params.Set("message", msg.Body)
	if s.cfg.EntityID != "" {
		params.Set("pe_id", s.cfg.EntityID)
	}
	templateID := s.cfg.TemplateID
	if msg.Metadata != nil {
		if override := strings.TrimSpace(msg.Metadata["template_id"]); override != "" {
			templateID = override
		}
	}
	if templateID != "" {
		params.Set("template_id", templateID)
	}

	req, err := newValidatedPostRequest(ctx, s.cfg.Endpoint, true, strings.NewReader(params.Encode()))
	if err != nil {
		return fmt.Errorf("failed to construct SMS request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("sms gateway request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if trimmed := readBoundedErrorBody(resp.Body, s.cfg.APIKey, url.QueryEscape(s.cfg.APIKey)); trimmed != "" {
			return fmt.Errorf("sms gateway returned HTTP %d: %s", resp.StatusCode, trimmed)
		}
		return fmt.Errorf("sms gateway returned HTTP %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseBytes))
	return nil
}

func (s *smsSender) Send(ctx context.Context, msg Message) error {
	if s.cfg.IsSimulated {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	sent := 0
	for _, recipient := range msg.Recipients {
		cleanPhone, err := normalizePhoneRecipient(recipient)
		if err != nil {
			return err
		}
		if cleanPhone == "" {
			continue
		}
		if err := s.sendOne(ctx, cleanPhone, msg); err != nil {
			return err
		}
		sent++
	}
	if sent == 0 {
		return ErrEmptyRecipients
	}

	return nil
}
