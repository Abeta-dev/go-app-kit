// SPDX-License-Identifier: MIT

package notifications

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Standard Resend inbound webhook event types.
const (
	ResendEventEmailSent            = "email.sent"
	ResendEventEmailDelivered       = "email.delivered"
	ResendEventEmailDeliveryDelayed = "email.delivery_delayed"
	ResendEventEmailBounced         = "email.bounced"
	ResendEventEmailComplained      = "email.complained"
	ResendEventEmailOpened          = "email.opened"
	ResendEventEmailClicked         = "email.clicked"
	ResendEventEmailFailed          = "email.failed"

	maxResendWebhookBodyBytes = 1 << 20
)

// ErrInvalidResendWebhook is returned when a Resend webhook payload is empty,
// exceeds maxResendWebhookBodyBytes, is malformed JSON, or omits a valid event type.
var ErrInvalidResendWebhook = errors.New("notifications: invalid resend webhook payload")

// ResendWebhookBounce holds bounce diagnostic metadata attached to "email.bounced" events.
type ResendWebhookBounce struct {
	Type    string `json:"type,omitempty"`
	SubType string `json:"subType,omitempty"`
	Message string `json:"message,omitempty"`
}

// ResendWebhookData holds the email metadata delivered in ResendWebhookEvent.Data.
type ResendWebhookData struct {
	EmailID string               `json:"email_id,omitempty"`
	From    string               `json:"from,omitempty"`
	To      []string             `json:"to,omitempty"`
	Subject string               `json:"subject,omitempty"`
	Bounce  *ResendWebhookBounce `json:"bounce,omitempty"`
}

// ResendWebhookEvent represents a decoded Resend inbound webhook event payload.
// Pair ParseResendWebhookEvent with StandardWebhookVerifier (or VerifyStandardWebhook)
// to verify the Svix/Standard Webhooks signature before parsing the request body.
type ResendWebhookEvent struct {
	Type      string            `json:"type"`
	CreatedAt time.Time         `json:"created_at,omitzero"`
	Data      ResendWebhookData `json:"data"`
}

func normalizeResendWebhookData(d *ResendWebhookData) {
	d.EmailID = strings.TrimSpace(d.EmailID)
	d.From = strings.TrimSpace(d.From)
	d.Subject = strings.TrimSpace(d.Subject)
	if len(d.To) > 0 {
		cleaned := make([]string, 0, len(d.To))
		for _, addr := range d.To {
			if trimmed := strings.TrimSpace(addr); trimmed != "" {
				cleaned = append(cleaned, trimmed)
			}
		}
		if len(cleaned) == 0 {
			cleaned = nil
		}
		d.To = cleaned
	}
	if d.Bounce != nil {
		d.Bounce.Type = strings.TrimSpace(d.Bounce.Type)
		d.Bounce.SubType = strings.TrimSpace(d.Bounce.SubType)
		d.Bounce.Message = strings.TrimSpace(d.Bounce.Message)
	}
}

// ParseResendWebhookEvent decodes and validates a verified Resend webhook JSON payload.
func ParseResendWebhookEvent(body []byte) (ResendWebhookEvent, error) {
	if len(body) > maxResendWebhookBodyBytes {
		return ResendWebhookEvent{}, fmt.Errorf("%w: payload exceeds %d bytes", ErrInvalidResendWebhook, maxResendWebhookBodyBytes)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return ResendWebhookEvent{}, fmt.Errorf("%w: empty body", ErrInvalidResendWebhook)
	}

	var evt ResendWebhookEvent
	if err := json.Unmarshal(body, &evt); err != nil {
		return ResendWebhookEvent{}, fmt.Errorf("%w: %w", ErrInvalidResendWebhook, err)
	}

	if hasASCIIControl(evt.Type) {
		return ResendWebhookEvent{}, fmt.Errorf("%w: invalid event type", ErrInvalidResendWebhook)
	}
	evt.Type = strings.TrimSpace(evt.Type)
	if evt.Type == "" {
		return ResendWebhookEvent{}, fmt.Errorf("%w: missing event type", ErrInvalidResendWebhook)
	}

	if !evt.CreatedAt.IsZero() {
		evt.CreatedAt = evt.CreatedAt.UTC()
	}
	normalizeResendWebhookData(&evt.Data)
	return evt, nil
}

// IsPermanentSuppression reports whether the event signals that future non-essential
// email delivery to the recipient should be permanently suppressed:
//   - "email.complained" (recipient spam complaint)
//   - "email.bounced" when bounce.type is "Permanent", "hard", or omitted/empty in
//     legacy bounce payloads; explicit non-permanent bounce types such as
//     "Transient" or "Undetermined" return false.
func (e ResendWebhookEvent) IsPermanentSuppression() bool {
	switch strings.ToLower(strings.TrimSpace(e.Type)) {
	case ResendEventEmailComplained:
		return true
	case ResendEventEmailBounced:
		if e.Data.Bounce == nil {
			return true
		}
		bt := strings.TrimSpace(e.Data.Bounce.Type)
		return bt == "" || strings.EqualFold(bt, "permanent") || strings.EqualFold(bt, "hard")
	default:
		return false
	}
}
