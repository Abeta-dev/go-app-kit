// SPDX-License-Identifier: MIT

package notifications

import (
	"bytes"
	"context"
	"encoding/json"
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
	// ErrWhatsAppTokenMissing is returned when the WhatsApp Cloud API access token is missing.
	ErrWhatsAppTokenMissing = errors.New("whatsapp access token is required")
	// ErrWhatsAppPhoneIDMissing is returned when the WhatsApp phone number ID is missing.
	ErrWhatsAppPhoneIDMissing = errors.New("whatsapp phone number id is required")
	// ErrInvalidTemplateParams is returned when template_params_json metadata is not a valid JSON array.
	ErrInvalidTemplateParams = errors.New("whatsapp template_params_json must be a valid JSON array")
)

// WhatsAppConfig configures the Meta WhatsApp Cloud API sender.
type WhatsAppConfig struct {
	AccessToken   string
	PhoneNumberID string
	BaseURL       string // defaults to "https://graph.facebook.com/v20.0"
	HTTPClient    *http.Client
	IsSimulated   bool // If true, logs delivery without making external HTTP calls
}

type whatsAppSender struct {
	cfg WhatsAppConfig
}

// NewWhatsAppSender creates a new Sender for delivering messages over the Meta WhatsApp Cloud API.
func NewWhatsAppSender(cfg WhatsAppConfig) (Sender, error) {
	if cfg.AccessToken == "" {
		cfg.AccessToken = os.Getenv("WHATSAPP_ACCESS_TOKEN")
	}
	if cfg.PhoneNumberID == "" {
		cfg.PhoneNumberID = os.Getenv("WHATSAPP_PHONE_NUMBER_ID")
	}
	cfg.AccessToken = strings.TrimSpace(cfg.AccessToken)
	cfg.PhoneNumberID = strings.TrimSpace(cfg.PhoneNumberID)

	if !cfg.IsSimulated {
		if cfg.AccessToken == "" {
			return nil, ErrWhatsAppTokenMissing
		}
		if hasASCIIControl(cfg.AccessToken) {
			return nil, errors.New("notifications: whatsapp access token contains invalid characters")
		}
		if cfg.PhoneNumberID == "" {
			return nil, ErrWhatsAppPhoneIDMissing
		}
		if err := validatePathSegment(cfg.PhoneNumberID); err != nil {
			return nil, fmt.Errorf("notifications: invalid whatsapp phone number id: %w", err)
		}
	}

	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://graph.facebook.com/v20.0"
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newNoRedirectHTTPClient(10 * time.Second)
	}

	return &whatsAppSender{cfg: cfg}, nil
}

func (s *whatsAppSender) Channel() Channel {
	return ChannelWhatsApp
}

func allJSONElementsStartWith(elems []json.RawMessage, prefix byte) bool {
	for _, elem := range elems {
		trimmed := bytes.TrimSpace(elem)
		if len(trimmed) == 0 || trimmed[0] != prefix {
			return false
		}
	}
	return true
}

func parseWhatsAppTemplateComponents(rawParams string) ([]map[string]any, error) {
	trimmed := strings.TrimSpace(rawParams)
	if !strings.HasPrefix(trimmed, "[") {
		return nil, ErrInvalidTemplateParams
	}

	var rawElems []json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &rawElems); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTemplateParams, err)
	}
	if len(rawElems) == 0 {
		return nil, nil
	}

	if allJSONElementsStartWith(rawElems, '"') {
		var strParams []string
		_ = json.Unmarshal([]byte(trimmed), &strParams)
		params := make([]map[string]string, 0, len(strParams))
		for _, v := range strParams {
			params = append(params, map[string]string{
				"type": "text",
				"text": v,
			})
		}
		return []map[string]any{{
			"type":       "body",
			"parameters": params,
		}}, nil
	}

	if !allJSONElementsStartWith(rawElems, '{') {
		return nil, ErrInvalidTemplateParams
	}

	var objParams []map[string]any
	_ = json.Unmarshal([]byte(trimmed), &objParams)
	if _, hasParams := objParams[0]["parameters"]; hasParams {
		return objParams, nil
	}
	return []map[string]any{{
		"type":       "body",
		"parameters": objParams,
	}}, nil
}

func buildWhatsAppTemplatePayload(cleanPhone string, meta map[string]string) (map[string]any, error) {
	lang := strings.TrimSpace(meta["template_lang"])
	if lang == "" {
		lang = "en"
	}

	tmpl := map[string]any{
		"name": strings.TrimSpace(meta["template_name"]),
		"language": map[string]string{
			"code": lang,
		},
	}

	if rawParams := strings.TrimSpace(meta["template_params_json"]); rawParams != "" {
		components, err := parseWhatsAppTemplateComponents(rawParams)
		if err != nil {
			return nil, err
		}
		if len(components) > 0 {
			tmpl["components"] = components
		}
	}

	return map[string]any{
		"messaging_product": "whatsapp",
		"recipient_type":    "individual",
		"to":                cleanPhone,
		"type":              "template",
		"template":          tmpl,
	}, nil
}

func buildWhatsAppPayload(cleanPhone string, msg Message) (map[string]any, error) {
	if msg.Metadata != nil && strings.TrimSpace(msg.Metadata["template_name"]) != "" {
		return buildWhatsAppTemplatePayload(cleanPhone, msg.Metadata)
	}
	return map[string]any{
		"messaging_product": "whatsapp",
		"recipient_type":    "individual",
		"to":                cleanPhone,
		"type":              "text",
		"text": map[string]string{
			"body": msg.Body,
		},
	}, nil
}

func (s *whatsAppSender) sendOne(ctx context.Context, cleanPhone string, msg Message) error {
	payload, err := buildWhatsAppPayload(cleanPhone, msg)
	if err != nil {
		return err
	}

	bodyBytes, _ := json.Marshal(payload)
	endpoint := fmt.Sprintf("%s/%s/messages", strings.TrimSuffix(s.cfg.BaseURL, "/"), url.PathEscape(s.cfg.PhoneNumberID))
	req, err := newValidatedPostRequest(ctx, endpoint, false, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("failed to construct whatsapp request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+s.cfg.AccessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("whatsapp dispatch request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("whatsapp API returned status %d: %s", resp.StatusCode, readBoundedErrorBody(resp.Body, s.cfg.AccessToken))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorResponseBytes))
	return nil
}

func (s *whatsAppSender) Send(ctx context.Context, msg Message) error {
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
