// SPDX-License-Identifier: MIT

package expirywatch

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func timePtr(t time.Time) *time.Time {
	return &t
}

func TestEvaluate(t *testing.T) {
	baseNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	warnWindow := 30 * 24 * time.Hour

	t.Run("empty input returns zero compliance and empty slices", func(t *testing.T) {
		rep := Evaluate(nil, baseNow, warnWindow)
		if rep.Total != 0 {
			t.Fatalf("expected Total=0, got %d", rep.Total)
		}
		if rep.CompliancePct != 0 {
			t.Fatalf("expected CompliancePct=0, got %v", rep.CompliancePct)
		}
		if len(rep.Items) != 0 || len(rep.Alerts) != 0 {
			t.Fatalf("expected empty Items and Alerts, got %d and %d", len(rep.Items), len(rep.Alerts))
		}
		if !rep.EvaluatedAt.Equal(baseNow) {
			t.Fatalf("expected EvaluatedAt=%v, got %v", baseNow, rep.EvaluatedAt)
		}
	})

	t.Run("zero now defaults to current UTC time and negative warnWindow clamps to zero", func(t *testing.T) {
		future := time.Now().UTC().Add(48 * time.Hour)
		rep := Evaluate([]Item{
			{
				ID:        "doc-1",
				OwnerName: "Abeta Cloud",
				Category:  "security",
				DocType:   "tls_certificate",
				ExpiresAt: &future,
			},
		}, time.Time{}, -5*time.Hour)

		if rep.EvaluatedAt.IsZero() {
			t.Fatal("expected EvaluatedAt to default to non-zero UTC time")
		}
		if rep.VerifiedCount != 1 {
			t.Fatalf("expected VerifiedCount=1 with clamped warnWindow, got %d", rep.VerifiedCount)
		}
	})

	t.Run("classifies verified, expiring, expired, and pending with sorted alerts", func(t *testing.T) {
		zeroTime := time.Time{}
		items := []Item{
			{
				ID:        "doc-verified",
				OwnerName: "Alpha Org",
				Category:  "compliance",
				DocType:   "iso_certificate",
				ExpiresAt: timePtr(baseNow.Add(90 * 24 * time.Hour)),
			},
			{
				ID:        "doc-expiring-later",
				OwnerName: "Beta Org",
				Category:  "licensing",
				DocType:   "software_license",
				ExpiresAt: timePtr(baseNow.Add(20 * 24 * time.Hour)),
			},
			{
				ID:        "doc-expiring-tie-b",
				OwnerName: "Gamma Org",
				Category:  "licensing",
				DocType:   "api_key_cert",
				ExpiresAt: timePtr(baseNow.Add(5 * 24 * time.Hour)),
			},
			{
				ID:        "doc-expiring-tie-a",
				OwnerName: "Delta Org",
				Category:  "licensing",
				DocType:   "api_key_cert",
				ExpiresAt: timePtr(baseNow.Add(5 * 24 * time.Hour)),
			},
			{
				ID:        "doc-expired-exact",
				OwnerName: "Epsilon Org",
				Category:  "tax",
				DocType:   "registration_license",
				ExpiresAt: timePtr(baseNow),
			},
			{
				ID:        "doc-expired-past",
				OwnerName: "Zeta Org",
				Category:  "insurance",
				DocType:   "liability_policy",
				ExpiresAt: timePtr(baseNow.Add(-36 * time.Hour)),
			},
			{
				ID:        "doc-pending-nil",
				OwnerName: "Eta Org",
				Category:  "onboarding",
				DocType:   "vendor_agreement",
				ExpiresAt: nil,
			},
			{
				ID:        "doc-pending-zero",
				OwnerName: "Theta Org",
				Category:  "onboarding",
				DocType:   "vendor_agreement",
				ExpiresAt: &zeroTime,
			},
		}

		rep := Evaluate(items, baseNow, warnWindow)

		if rep.Total != 8 {
			t.Fatalf("expected Total=8, got %d", rep.Total)
		}
		if rep.VerifiedCount != 1 {
			t.Fatalf("expected VerifiedCount=1, got %d", rep.VerifiedCount)
		}
		if rep.ExpiringCount != 3 {
			t.Fatalf("expected ExpiringCount=3, got %d", rep.ExpiringCount)
		}
		if rep.ExpiredCount != 2 {
			t.Fatalf("expected ExpiredCount=2, got %d", rep.ExpiredCount)
		}
		if rep.PendingCount != 2 {
			t.Fatalf("expected PendingCount=2, got %d", rep.PendingCount)
		}

		// 4 compliant (1 verified + 3 expiring) out of 8 => 50.0%
		if rep.CompliancePct != 50.0 {
			t.Fatalf("expected CompliancePct=50.0, got %v", rep.CompliancePct)
		}

		if len(rep.Alerts) != 5 {
			t.Fatalf("expected 5 alerts, got %d", len(rep.Alerts))
		}

		wantAlertOrder := []string{
			"doc-expired-past",
			"doc-expired-exact",
			"doc-expiring-tie-a",
			"doc-expiring-tie-b",
			"doc-expiring-later",
		}
		for i, wantID := range wantAlertOrder {
			if rep.Alerts[i].ItemID != wantID {
				t.Fatalf("alert[%d]: expected %q, got %q", i, wantID, rep.Alerts[i].ItemID)
			}
		}

		if rep.Alerts[0].DaysLeft != -2 {
			t.Fatalf("expected -36h to yield DaysLeft=-2, got %d", rep.Alerts[0].DaysLeft)
		}
		if rep.Alerts[1].DaysLeft != 0 || rep.Alerts[1].Status != StatusExpired {
			t.Fatalf("expected exact expiry to yield StatusExpired and DaysLeft=0, got %s (%d)", rep.Alerts[1].Status, rep.Alerts[1].DaysLeft)
		}
		if rep.Items[0].Status != StatusVerified || rep.Items[0].DaysLeft != 90 {
			t.Fatalf("expected doc-verified StatusVerified/90d, got %s/%d", rep.Items[0].Status, rep.Items[0].DaysLeft)
		}
		if rep.Items[6].Status != StatusPending || rep.Items[6].DaysLeft != 0 {
			t.Fatalf("expected doc-pending-nil StatusPending/0d, got %s/%d", rep.Items[6].Status, rep.Items[6].DaysLeft)
		}
		for i, ev := range rep.Items {
			if ev.EffectiveWarnWindow != warnWindow {
				t.Fatalf("item[%d]: expected EffectiveWarnWindow=%v, got %v", i, warnWindow, ev.EffectiveWarnWindow)
			}
		}
	})
}

func TestEvaluatePerItemWarnWindow(t *testing.T) {
	baseNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	defaultWindow := 30 * 24 * time.Hour

	t.Run("shorter and longer overrides plus zero and negative fallbacks", func(t *testing.T) {
		ist := time.FixedZone("IST", 5*3600+30*60)
		items := []Item{
			{
				ID:         "shorter-verified",
				OwnerName:  "Alpha",
				Category:   "security",
				DocType:    "tls_certificate",
				ExpiresAt:  timePtr(baseNow.Add(15 * 24 * time.Hour)),
				WarnWindow: 7 * 24 * time.Hour,
			},
			{
				ID:         "shorter-exact-boundary",
				OwnerName:  "Alpha",
				Category:   "security",
				DocType:    "tls_certificate",
				ExpiresAt:  timePtr(baseNow.Add(7 * 24 * time.Hour).In(ist)),
				WarnWindow: 7 * 24 * time.Hour,
			},
			{
				ID:         "longer-expiring",
				OwnerName:  "Beta",
				Category:   "compliance",
				DocType:    "iso_certificate",
				ExpiresAt:  timePtr(baseNow.Add(60 * 24 * time.Hour)),
				WarnWindow: 90 * 24 * time.Hour,
			},
			{
				ID:         "zero-fallback-expiring",
				OwnerName:  "Gamma",
				Category:   "licensing",
				DocType:    "software_license",
				ExpiresAt:  timePtr(baseNow.Add(20 * 24 * time.Hour)),
				WarnWindow: 0,
			},
			{
				ID:         "negative-fallback-expiring",
				OwnerName:  "Delta",
				Category:   "licensing",
				DocType:    "software_license",
				ExpiresAt:  timePtr(baseNow.Add(25 * 24 * time.Hour)),
				WarnWindow: -10 * 24 * time.Hour,
			},
			{
				ID:         "expired-with-override",
				OwnerName:  "Epsilon",
				Category:   "tax",
				DocType:    "filing",
				ExpiresAt:  timePtr(baseNow.Add(-2 * time.Hour)),
				WarnWindow: 60 * 24 * time.Hour,
			},
			{
				ID:         "pending-with-override",
				OwnerName:  "Zeta",
				Category:   "onboarding",
				DocType:    "agreement",
				ExpiresAt:  nil,
				WarnWindow: 14 * 24 * time.Hour,
			},
		}

		rep := Evaluate(items, baseNow, defaultWindow)

		if rep.Total != 7 || rep.VerifiedCount != 1 || rep.ExpiringCount != 4 || rep.ExpiredCount != 1 || rep.PendingCount != 1 {
			t.Fatalf("unexpected counts: total=%d verified=%d expiring=%d expired=%d pending=%d",
				rep.Total, rep.VerifiedCount, rep.ExpiringCount, rep.ExpiredCount, rep.PendingCount)
		}

		wantStatus := []Status{
			StatusVerified,
			StatusExpiring,
			StatusExpiring,
			StatusExpiring,
			StatusExpiring,
			StatusExpired,
			StatusPending,
		}
		wantWindow := []time.Duration{
			7 * 24 * time.Hour,
			7 * 24 * time.Hour,
			90 * 24 * time.Hour,
			defaultWindow,
			defaultWindow,
			60 * 24 * time.Hour,
			14 * 24 * time.Hour,
		}
		for i := range items {
			if rep.Items[i].Status != wantStatus[i] {
				t.Fatalf("item[%d] (%s): expected status %s, got %s", i, items[i].ID, wantStatus[i], rep.Items[i].Status)
			}
			if rep.Items[i].EffectiveWarnWindow != wantWindow[i] {
				t.Fatalf("item[%d] (%s): expected EffectiveWarnWindow=%v, got %v", i, items[i].ID, wantWindow[i], rep.Items[i].EffectiveWarnWindow)
			}
		}

		wantAlerts := []string{
			"expired-with-override",
			"shorter-exact-boundary",
			"zero-fallback-expiring",
			"negative-fallback-expiring",
			"longer-expiring",
		}
		if len(rep.Alerts) != len(wantAlerts) {
			t.Fatalf("expected %d alerts, got %d", len(wantAlerts), len(rep.Alerts))
		}
		for i, wantID := range wantAlerts {
			if rep.Alerts[i].ItemID != wantID {
				t.Fatalf("alert[%d]: expected %q, got %q", i, wantID, rep.Alerts[i].ItemID)
			}
		}
	})

	t.Run("positive item WarnWindow still applies when default warnWindow is non-positive", func(t *testing.T) {
		items := []Item{
			{
				ID:         "override-active",
				ExpiresAt:  timePtr(baseNow.Add(10 * 24 * time.Hour)),
				WarnWindow: 14 * 24 * time.Hour,
			},
			{
				ID:         "fallback-zero",
				ExpiresAt:  timePtr(baseNow.Add(10 * 24 * time.Hour)),
				WarnWindow: -1 * time.Hour,
			},
		}

		rep := Evaluate(items, baseNow, -5*time.Hour)
		if rep.Items[0].Status != StatusExpiring || rep.Items[0].EffectiveWarnWindow != 14*24*time.Hour {
			t.Fatalf("expected override-active EXPIRING with 14d window, got %s (%v)", rep.Items[0].Status, rep.Items[0].EffectiveWarnWindow)
		}
		if rep.Items[1].Status != StatusVerified || rep.Items[1].EffectiveWarnWindow != 0 {
			t.Fatalf("expected fallback-zero VERIFIED with 0 window, got %s (%v)", rep.Items[1].Status, rep.Items[1].EffectiveWarnWindow)
		}
	})

	t.Run("Evaluate defensively copies ExpiresAt pointers and preserves JSON tags", func(t *testing.T) {
		exp := baseNow.Add(10 * 24 * time.Hour)
		origExp := exp
		rep := Evaluate([]Item{
			{
				ID:         "clone-check",
				ExpiresAt:  &exp,
				WarnWindow: 14 * 24 * time.Hour,
			},
			{
				ID:        "zero-window-json",
				ExpiresAt: timePtr(baseNow.Add(5 * 24 * time.Hour)),
			},
		}, baseNow, 0)

		// Mutate caller pointer after Evaluate.
		exp = baseNow.Add(-99 * 24 * time.Hour)
		if !rep.Items[0].Item.ExpiresAt.Equal(origExp) {
			t.Fatalf("expected defensive copy of ExpiresAt=%v, got %v", origExp, rep.Items[0].Item.ExpiresAt)
		}

		withWindowJSON, err := json.Marshal(rep.Items[0])
		if err != nil {
			t.Fatalf("marshal rep.Items[0]: %v", err)
		}
		if !strings.Contains(string(withWindowJSON), `"warn_window":`) {
			t.Fatalf("expected warn_window JSON field, got %s", withWindowJSON)
		}
		if !strings.Contains(string(withWindowJSON), `"effective_warn_window":`) {
			t.Fatalf("expected effective_warn_window JSON field, got %s", withWindowJSON)
		}

		var decoded EvaluatedItem
		if err := json.Unmarshal(withWindowJSON, &decoded); err != nil {
			t.Fatalf("unmarshal EvaluatedItem: %v", err)
		}
		if decoded.Item.WarnWindow != 14*24*time.Hour || decoded.EffectiveWarnWindow != 14*24*time.Hour {
			t.Fatalf("round-trip mismatch: item.WarnWindow=%v effective=%v", decoded.Item.WarnWindow, decoded.EffectiveWarnWindow)
		}

		zeroWindowJSON, err := json.Marshal(rep.Items[1])
		if err != nil {
			t.Fatalf("marshal rep.Items[1]: %v", err)
		}
		if strings.Contains(string(zeroWindowJSON), `"warn_window"`) {
			t.Fatalf("expected zero warn_window to be omitted, got %s", zeroWindowJSON)
		}
		if strings.Contains(string(zeroWindowJSON), `"effective_warn_window"`) {
			t.Fatalf("expected zero effective_warn_window to be omitted, got %s", zeroWindowJSON)
		}
	})
}

func TestEvaluateByCategory(t *testing.T) {
	baseNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	defaultWindow := 30 * 24 * time.Hour

	t.Run("empty input returns non-nil empty map", func(t *testing.T) {
		gotNil := EvaluateByCategory(nil, baseNow, defaultWindow)
		if gotNil == nil || len(gotNil) != 0 {
			t.Fatalf("expected non-nil empty map for nil input, got %#v", gotNil)
		}

		gotEmpty := EvaluateByCategory([]Item{}, baseNow, defaultWindow)
		if gotEmpty == nil || len(gotEmpty) != 0 {
			t.Fatalf("expected non-nil empty map for empty slice, got %#v", gotEmpty)
		}
	})

	t.Run("groups by trimmed category and defaults blank categories to uncategorized", func(t *testing.T) {
		items := []Item{
			{
				ID:        "sec-1",
				Category:  "  security  ",
				ExpiresAt: timePtr(baseNow.Add(5 * 24 * time.Hour)),
			},
			{
				ID:         "sec-2",
				Category:   "security",
				ExpiresAt:  timePtr(baseNow.Add(15 * 24 * time.Hour)),
				WarnWindow: 7 * 24 * time.Hour,
			},
			{
				ID:        "lic-1",
				Category:  "\tlicensing\n",
				ExpiresAt: timePtr(baseNow.Add(-24 * time.Hour)),
			},
			{
				ID:        "blank-empty",
				Category:  "",
				ExpiresAt: timePtr(baseNow.Add(10 * 24 * time.Hour)),
			},
			{
				ID:        "blank-spaces",
				Category:  "   \t\n  ",
				ExpiresAt: nil,
			},
			{
				ID:        "explicit-uncat",
				Category:  DefaultCategory,
				ExpiresAt: timePtr(baseNow.Add(60 * 24 * time.Hour)),
			},
		}

		reports := EvaluateByCategory(items, baseNow, defaultWindow)
		if len(reports) != 3 {
			t.Fatalf("expected 3 categories, got %d (%v)", len(reports), reports)
		}

		sec := reports["security"]
		if sec.Total != 2 || sec.ExpiringCount != 1 || sec.VerifiedCount != 1 || sec.CompliancePct != 100.0 {
			t.Fatalf("unexpected security report: %+v", sec)
		}
		if sec.Items[1].EffectiveWarnWindow != 7*24*time.Hour {
			t.Fatalf("expected per-item WarnWindow=7d in security report, got %v", sec.Items[1].EffectiveWarnWindow)
		}

		lic := reports["licensing"]
		if lic.Total != 1 || lic.ExpiredCount != 1 || lic.CompliancePct != 0.0 || len(lic.Alerts) != 1 {
			t.Fatalf("unexpected licensing report: %+v", lic)
		}

		uncat := reports[DefaultCategory]
		if uncat.Total != 3 || uncat.ExpiringCount != 1 || uncat.PendingCount != 1 || uncat.VerifiedCount != 1 {
			t.Fatalf("unexpected uncategorized report: %+v", uncat)
		}
		// 2 compliant (1 expiring + 1 verified) out of 3 => 66.67%
		if uncat.CompliancePct != 66.67 {
			t.Fatalf("expected uncategorized CompliancePct=66.67, got %v", uncat.CompliancePct)
		}

		for cat, rep := range reports {
			if !rep.EvaluatedAt.Equal(baseNow) {
				t.Fatalf("category %q: expected EvaluatedAt=%v, got %v", cat, baseNow, rep.EvaluatedAt)
			}
		}
	})

	t.Run("zero now resolves one shared UTC EvaluatedAt across all categories", func(t *testing.T) {
		future := time.Now().UTC().Add(48 * time.Hour)
		reports := EvaluateByCategory([]Item{
			{ID: "a", Category: "cat-a", ExpiresAt: &future},
			{ID: "b", Category: "cat-b", ExpiresAt: &future},
		}, time.Time{}, defaultWindow)

		if len(reports) != 2 {
			t.Fatalf("expected 2 categories, got %d", len(reports))
		}
		tA := reports["cat-a"].EvaluatedAt
		tB := reports["cat-b"].EvaluatedAt
		if tA.IsZero() || !tA.Equal(tB) {
			t.Fatalf("expected shared non-zero EvaluatedAt across categories, got %v vs %v", tA, tB)
		}
	})
}

func TestUpcomingWithin(t *testing.T) {
	baseNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	defaultWindow := 30 * 24 * time.Hour

	t.Run("non-positive window or empty report returns non-nil empty slice", func(t *testing.T) {
		rep := Evaluate([]Item{
			{ID: "exp-1", ExpiresAt: timePtr(baseNow.Add(2 * 24 * time.Hour))},
		}, baseNow, defaultWindow)

		for _, w := range []time.Duration{0, -time.Second, -24 * time.Hour} {
			got := UpcomingWithin(rep, w)
			if got == nil || len(got) != 0 {
				t.Fatalf("window=%v: expected non-nil empty slice, got %#v", w, got)
			}
		}

		emptyRep := Evaluate(nil, baseNow, defaultWindow)
		if got := UpcomingWithin(emptyRep, 7*24*time.Hour); got == nil || len(got) != 0 {
			t.Fatalf("empty report: expected non-nil empty slice, got %#v", got)
		}
	})

	t.Run("filters StatusExpiring within inclusive window, excludes other statuses, and sorts deterministically", func(t *testing.T) {
		ist := time.FixedZone("IST", 5*3600+30*60)
		items := []Item{
			{
				ID:        "expiring-10d",
				ExpiresAt: timePtr(baseNow.Add(10 * 24 * time.Hour)),
			},
			{
				ID:        "expiring-7d-exact",
				ExpiresAt: timePtr(baseNow.Add(7 * 24 * time.Hour)),
			},
			{
				ID:        "expiring-7d-plus-1ns",
				ExpiresAt: timePtr(baseNow.Add(7*24*time.Hour + time.Nanosecond)),
			},
			{
				ID:        "expiring-3d-tie-b",
				ExpiresAt: timePtr(baseNow.Add(3 * 24 * time.Hour)),
			},
			{
				ID:        "expiring-3d-tie-a",
				ExpiresAt: timePtr(baseNow.Add(3 * 24 * time.Hour).In(ist)),
			},
			{
				// Verified because of shorter per-item WarnWindow even though within 7d filter.
				ID:         "verified-short-window",
				ExpiresAt:  timePtr(baseNow.Add(5 * 24 * time.Hour)),
				WarnWindow: 2 * 24 * time.Hour,
			},
			{
				ID:        "expired-past",
				ExpiresAt: timePtr(baseNow.Add(-1 * time.Hour)),
			},
			{
				ID:        "expired-exact",
				ExpiresAt: timePtr(baseNow),
			},
			{
				ID:        "pending-nil",
				ExpiresAt: nil,
			},
		}

		rep := Evaluate(items, baseNow, defaultWindow)
		got := UpcomingWithin(rep, 7*24*time.Hour)

		wantOrder := []string{
			"expiring-3d-tie-a",
			"expiring-3d-tie-b",
			"expiring-7d-exact",
		}
		if len(got) != len(wantOrder) {
			t.Fatalf("expected %d upcoming items, got %d (%+v)", len(wantOrder), len(got), got)
		}
		for i, wantID := range wantOrder {
			if got[i].Item.ID != wantID {
				t.Fatalf("upcoming[%d]: expected %q, got %q", i, wantID, got[i].Item.ID)
			}
			if got[i].Status != StatusExpiring {
				t.Fatalf("upcoming[%d]: expected StatusExpiring, got %s", i, got[i].Status)
			}
		}

		// Verify no matches when window is tighter than soonest expiring item.
		none := UpcomingWithin(rep, 24*time.Hour)
		if none == nil || len(none) != 0 {
			t.Fatalf("expected empty slice when no items expire within 24h, got %#v", none)
		}

		// Defensive copy check: mutating returned slice and ExpiresAt must not affect report.Items.
		origExp := *rep.Items[4].Item.ExpiresAt
		*got[0].Item.ExpiresAt = baseNow.Add(-365 * 24 * time.Hour)
		got[0].Item.ID = "mutated"
		if !rep.Items[4].Item.ExpiresAt.Equal(origExp) || rep.Items[4].Item.ID != "expiring-3d-tie-a" {
			t.Fatalf("mutating UpcomingWithin result corrupted source Report: %+v", rep.Items[4])
		}
	})

	t.Run("handles hand-constructed reports with zero EvaluatedAt, nil/zero/past ExpiresAt, and bogus ExpiringCount", func(t *testing.T) {
		zeroTime := time.Time{}
		now := time.Now().UTC()
		inOneHour := now.Add(time.Hour)
		past := now.Add(-time.Hour)

		handBuilt := Report{
			EvaluatedAt:   time.Time{}, // zero EvaluatedAt falls back to time.Now().UTC()
			ExpiringCount: -5,          // negative count must not panic
			Items: []EvaluatedItem{
				{Item: Item{ID: "nil-exp", ExpiresAt: nil}, Status: StatusExpiring},
				{Item: Item{ID: "zero-exp", ExpiresAt: &zeroTime}, Status: StatusExpiring},
				{Item: Item{ID: "past-exp", ExpiresAt: &past}, Status: StatusExpiring},
				{Item: Item{ID: "valid-exp", ExpiresAt: &inOneHour}, Status: StatusExpiring},
			},
		}

		got := UpcomingWithin(handBuilt, 2*time.Hour)
		if len(got) != 1 || got[0].Item.ID != "valid-exp" {
			t.Fatalf("expected only valid-exp, got %+v", got)
		}

		// Exact remaining == 0 on hand-constructed StatusExpiring item is included.
		exactRep := Report{
			EvaluatedAt:   baseNow,
			ExpiringCount: 9999, // oversized count safely clamped
			Items: []EvaluatedItem{
				{Item: Item{ID: "exact-zero", ExpiresAt: timePtr(baseNow)}, Status: StatusExpiring},
			},
		}
		gotExact := UpcomingWithin(exactRep, time.Minute)
		if len(gotExact) != 1 || gotExact[0].Item.ID != "exact-zero" {
			t.Fatalf("expected exact-zero included at remaining==0, got %+v", gotExact)
		}
	})
}
