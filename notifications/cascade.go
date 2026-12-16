// SPDX-License-Identifier: MIT

package notifications

import (
	"strings"
	"time"
)

// Additional delivery channel identifiers for 24-hour service-window cascade routing.
const (
	ChannelWhatsAppSession  Channel = "WHATSAPP_SESSION"
	ChannelWhatsAppTemplate Channel = "WHATSAPP_TEMPLATE"
	ChannelDLTSMS           Channel = "DLT_SMS"
)

// ServiceWindow tracks an active 24-hour customer-service messaging window for a recipient.
type ServiceWindow struct {
	Recipient string    `json:"recipient"`
	ExpiresAt time.Time `json:"expires_at"`
}

// IsOpen reports whether the customer-service window has a non-empty recipient
// and expires strictly after now.
func (w *ServiceWindow) IsOpen(now time.Time) bool {
	if w == nil || strings.TrimSpace(w.Recipient) == "" || w.ExpiresAt.IsZero() {
		return false
	}
	return w.ExpiresAt.UTC().After(now.UTC())
}

// CascadePolicy defines channel routing preferences and per-message cost estimates
// (in minor currency units) for EvaluateCascade.
type CascadePolicy struct {
	PreferFreeSessionWindow bool
	FallbackToSMSOnUrgent   bool
	TemplateCostMinorUnits  int64
	SMSCostMinorUnits       int64
}

// CascadeDecision captures the selected delivery channel, cost status, and routing rationale.
type CascadeDecision struct {
	Channel                 Channel `json:"channel"`
	IsZeroCost              bool    `json:"is_zero_cost"`
	EstimatedCostMinorUnits int64   `json:"estimated_cost_minor_units"`
	Reason                  string  `json:"reason"`
}

// EvaluateCascade selects the most cost-effective delivery channel given the current
// timestamp, an optional recipient 24-hour ServiceWindow, urgency, and CascadePolicy.
func EvaluateCascade(now time.Time, window *ServiceWindow, urgent bool, policy CascadePolicy) CascadeDecision {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	templateCost := max(policy.TemplateCostMinorUnits, 0)
	smsCost := max(policy.SMSCostMinorUnits, 0)

	if policy.PreferFreeSessionWindow && window.IsOpen(now) {
		return CascadeDecision{
			Channel:                 ChannelWhatsAppSession,
			IsZeroCost:              true,
			EstimatedCostMinorUnits: 0,
			Reason:                  "active 24h customer-service window available; routing via zero-cost session message",
		}
	}

	if urgent {
		if policy.FallbackToSMSOnUrgent {
			return CascadeDecision{
				Channel:                 ChannelDLTSMS,
				IsZeroCost:              smsCost == 0,
				EstimatedCostMinorUnits: smsCost,
				Reason:                  "urgent delivery outside open session window; falling back to DLT SMS",
			}
		}
		return CascadeDecision{
			Channel:                 ChannelWhatsAppTemplate,
			IsZeroCost:              templateCost == 0,
			EstimatedCostMinorUnits: templateCost,
			Reason:                  "urgent delivery outside open session window; routing via template message",
		}
	}

	if window != nil && strings.TrimSpace(window.Recipient) != "" {
		return CascadeDecision{
			Channel:                 ChannelInApp,
			IsZeroCost:              true,
			EstimatedCostMinorUnits: 0,
			Reason:                  "non-urgent delivery outside open session window; routing via zero-cost in-app channel",
		}
	}

	return CascadeDecision{
		Channel:                 ChannelEmail,
		IsZeroCost:              true,
		EstimatedCostMinorUnits: 0,
		Reason:                  "non-urgent delivery without active messaging recipient; routing via zero-cost email fallback",
	}
}

// EvaluateCascadeWithPush extends EvaluateCascade by prioritizing zero-cost push delivery
// whenever the recipient has at least one active Web/Mobile push registration.
// When hasActivePush is false, it falls back identically to EvaluateCascade.
func EvaluateCascadeWithPush(now time.Time, window *ServiceWindow, hasActivePush, urgent bool, policy CascadePolicy) CascadeDecision {
	if hasActivePush {
		return CascadeDecision{
			Channel:                 ChannelPush,
			IsZeroCost:              true,
			EstimatedCostMinorUnits: 0,
			Reason:                  "active push device registered; routing via zero-cost push channel",
		}
	}
	return EvaluateCascade(now, window, urgent, policy)
}
