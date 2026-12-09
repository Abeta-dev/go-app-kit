// SPDX-License-Identifier: MIT

package notifications

import (
	"testing"
	"time"
)

func TestServiceWindowIsOpen(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)

	var nilWindow *ServiceWindow
	if nilWindow.IsOpen(now) {
		t.Fatal("expected nil window to be closed")
	}

	blankRecipient := &ServiceWindow{Recipient: "   ", ExpiresAt: now.Add(time.Hour)}
	if blankRecipient.IsOpen(now) {
		t.Fatal("expected blank recipient window to be closed")
	}

	zeroExpiry := &ServiceWindow{Recipient: "+919876543210"}
	if zeroExpiry.IsOpen(now) {
		t.Fatal("expected zero ExpiresAt window to be closed")
	}

	expiredExact := &ServiceWindow{Recipient: "+919876543210", ExpiresAt: now}
	if expiredExact.IsOpen(now) {
		t.Fatal("expected boundary ExpiresAt == now to be closed")
	}

	openWindow := &ServiceWindow{Recipient: "+919876543210", ExpiresAt: now.Add(2 * time.Hour)}
	if !openWindow.IsOpen(now) {
		t.Fatal("expected future ExpiresAt window to be open")
	}
}

func TestEvaluateCascade(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)
	openWindow := &ServiceWindow{
		Recipient: "+919876543210",
		ExpiresAt: now.Add(12 * time.Hour),
	}
	closedWindow := &ServiceWindow{
		Recipient: "+919876543210",
		ExpiresAt: now.Add(-1 * time.Hour),
	}

	basePolicy := CascadePolicy{
		PreferFreeSessionWindow: true,
		FallbackToSMSOnUrgent:   true,
		TemplateCostMinorUnits:  85,
		SMSCostMinorUnits:       25,
	}

	cases := []struct {
		name         string
		now          time.Time
		window       *ServiceWindow
		urgent       bool
		policy       CascadePolicy
		wantChannel  Channel
		wantZeroCost bool
		wantCost     int64
	}{
		{
			name:         "prefers free 24h session window when open",
			now:          now,
			window:       openWindow,
			urgent:       true,
			policy:       basePolicy,
			wantChannel:  ChannelWhatsAppSession,
			wantZeroCost: true,
			wantCost:     0,
		},
		{
			name:         "urgent closed window falls back to DLT SMS when enabled",
			now:          now,
			window:       closedWindow,
			urgent:       true,
			policy:       basePolicy,
			wantChannel:  ChannelDLTSMS,
			wantZeroCost: false,
			wantCost:     25,
		},
		{
			name:   "urgent closed window uses WhatsApp template when SMS fallback disabled",
			now:    now,
			window: closedWindow,
			urgent: true,
			policy: CascadePolicy{
				PreferFreeSessionWindow: true,
				FallbackToSMSOnUrgent:   false,
				TemplateCostMinorUnits:  85,
				SMSCostMinorUnits:       25,
			},
			wantChannel:  ChannelWhatsAppTemplate,
			wantZeroCost: false,
			wantCost:     85,
		},
		{
			name:         "non-urgent closed window with recipient uses in-app zero-cost channel",
			now:          now,
			window:       closedWindow,
			urgent:       false,
			policy:       basePolicy,
			wantChannel:  ChannelInApp,
			wantZeroCost: true,
			wantCost:     0,
		},
		{
			name:         "non-urgent nil window uses email zero-cost fallback",
			now:          now,
			window:       nil,
			urgent:       false,
			policy:       basePolicy,
			wantChannel:  ChannelEmail,
			wantZeroCost: true,
			wantCost:     0,
		},
		{
			name:   "zero now defaults to UTC now and negative costs clamp to zero",
			now:    time.Time{},
			window: &ServiceWindow{Recipient: "+919876543210", ExpiresAt: time.Now().UTC().Add(-time.Hour)},
			urgent: true,
			policy: CascadePolicy{
				PreferFreeSessionWindow: false,
				FallbackToSMSOnUrgent:   false,
				TemplateCostMinorUnits:  -10,
				SMSCostMinorUnits:       -5,
			},
			wantChannel:  ChannelWhatsAppTemplate,
			wantZeroCost: true,
			wantCost:     0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decision := EvaluateCascade(tc.now, tc.window, tc.urgent, tc.policy)
			if decision.Channel != tc.wantChannel {
				t.Fatalf("expected channel %q, got %q", tc.wantChannel, decision.Channel)
			}
			if decision.IsZeroCost != tc.wantZeroCost {
				t.Fatalf("expected IsZeroCost=%v, got %v", tc.wantZeroCost, decision.IsZeroCost)
			}
			if decision.EstimatedCostMinorUnits != tc.wantCost {
				t.Fatalf("expected cost %d, got %d", tc.wantCost, decision.EstimatedCostMinorUnits)
			}
			if decision.Reason == "" {
				t.Fatal("expected non-empty Reason")
			}
		})
	}
}
