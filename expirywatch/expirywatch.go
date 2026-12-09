// SPDX-License-Identifier: MIT

// Package expirywatch evaluates document, certificate, and license expiry windows
// and computes organization-wide compliance summaries and prioritized renewal alerts.
package expirywatch

import (
	"math"
	"sort"
	"time"
)

// Status classifies the lifecycle state of a tracked document or license.
type Status string

// Lifecycle status constants returned by Evaluate.
const (
	StatusVerified Status = "VERIFIED"
	StatusExpiring Status = "EXPIRING"
	StatusExpired  Status = "EXPIRED"
	StatusPending  Status = "PENDING"
)

// Item represents a tracked document, certificate, or license belonging to an owner.
type Item struct {
	ID        string
	OwnerName string
	Category  string
	DocType   string
	ExpiresAt *time.Time
}

// EvaluatedItem pairs an input Item with its computed Status and remaining days.
type EvaluatedItem struct {
	Item     Item
	Status   Status
	DaysLeft int
}

// Alert highlights an expired or expiring Item requiring renewal action.
type Alert struct {
	ItemID    string
	OwnerName string
	Category  string
	DocType   string
	Status    Status
	DaysLeft  int
	ExpiresAt time.Time
}

// Report aggregates status counts, per-item classifications, soonest-first alerts,
// and the overall compliance percentage across all evaluated items.
type Report struct {
	EvaluatedAt   time.Time
	Total         int
	VerifiedCount int
	ExpiringCount int
	ExpiredCount  int
	PendingCount  int
	Items         []EvaluatedItem
	Alerts        []Alert
	CompliancePct float64
}

// Evaluate classifies each item against now and warnWindow, sorts Alerts
// soonest-first by expiration timestamp, and computes CompliancePct in [0, 100].
// Items with a nil or zero ExpiresAt are classified as StatusPending.
// Both StatusVerified and StatusExpiring count as currently valid toward CompliancePct;
// an empty input slice yields CompliancePct of 0.
func Evaluate(items []Item, now time.Time, warnWindow time.Duration) Report {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if warnWindow < 0 {
		warnWindow = 0
	}

	ref := now.UTC()
	report := Report{
		EvaluatedAt: ref,
		Total:       len(items),
		Items:       make([]EvaluatedItem, 0, len(items)),
		Alerts:      make([]Alert, 0),
	}

	if len(items) == 0 {
		return report
	}

	for _, item := range items {
		eval := evaluateItem(item, ref, warnWindow)
		report.Items = append(report.Items, eval)

		switch eval.Status {
		case StatusVerified:
			report.VerifiedCount++
		case StatusExpiring:
			report.ExpiringCount++
			report.Alerts = append(report.Alerts, Alert{
				ItemID:    item.ID,
				OwnerName: item.OwnerName,
				Category:  item.Category,
				DocType:   item.DocType,
				Status:    eval.Status,
				DaysLeft:  eval.DaysLeft,
				ExpiresAt: item.ExpiresAt.UTC(),
			})
		case StatusExpired:
			report.ExpiredCount++
			report.Alerts = append(report.Alerts, Alert{
				ItemID:    item.ID,
				OwnerName: item.OwnerName,
				Category:  item.Category,
				DocType:   item.DocType,
				Status:    eval.Status,
				DaysLeft:  eval.DaysLeft,
				ExpiresAt: item.ExpiresAt.UTC(),
			})
		case StatusPending:
			report.PendingCount++
		}
	}

	sort.Slice(report.Alerts, func(i, j int) bool {
		if !report.Alerts[i].ExpiresAt.Equal(report.Alerts[j].ExpiresAt) {
			return report.Alerts[i].ExpiresAt.Before(report.Alerts[j].ExpiresAt)
		}
		return report.Alerts[i].ItemID < report.Alerts[j].ItemID
	})

	compliant := report.VerifiedCount + report.ExpiringCount
	pct := (float64(compliant) / float64(report.Total)) * 100.0
	report.CompliancePct = math.Round(pct*100) / 100

	return report
}

func evaluateItem(item Item, ref time.Time, warnWindow time.Duration) EvaluatedItem {
	if item.ExpiresAt == nil || item.ExpiresAt.IsZero() {
		return EvaluatedItem{
			Item:     item,
			Status:   StatusPending,
			DaysLeft: 0,
		}
	}

	exp := item.ExpiresAt.UTC()
	remaining := exp.Sub(ref)
	daysLeft := computeDaysLeft(remaining)

	if remaining <= 0 {
		return EvaluatedItem{
			Item:     item,
			Status:   StatusExpired,
			DaysLeft: daysLeft,
		}
	}

	if remaining <= warnWindow {
		return EvaluatedItem{
			Item:     item,
			Status:   StatusExpiring,
			DaysLeft: daysLeft,
		}
	}

	return EvaluatedItem{
		Item:     item,
		Status:   StatusVerified,
		DaysLeft: daysLeft,
	}
}

func computeDaysLeft(remaining time.Duration) int {
	if remaining < 0 {
		return int(math.Floor(remaining.Hours() / 24))
	}
	return int(remaining / (24 * time.Hour))
}
