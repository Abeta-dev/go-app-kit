// SPDX-License-Identifier: MIT

package expirywatch

import (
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
	})
}
