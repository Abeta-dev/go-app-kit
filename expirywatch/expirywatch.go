// SPDX-License-Identifier: MIT

// Package expirywatch evaluates document, certificate, and license expiry windows
// and computes organization-wide compliance summaries and prioritized renewal alerts.
package expirywatch

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"time"
)

// DefaultCategory is the map key assigned by EvaluateByCategory to items whose
// Category is empty or contains only whitespace.
const DefaultCategory = "uncategorized"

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
// When WarnWindow is positive, Evaluate applies it instead of the call-level default
// warnWindow; non-positive values fall back to the call-level default.
type Item struct {
	ID         string
	OwnerName  string
	Category   string
	DocType    string
	ExpiresAt  *time.Time
	WarnWindow time.Duration `json:"warn_window,omitempty"`
}

// EvaluatedItem pairs an input Item with its computed Status, remaining days,
// and the effective warning window applied during evaluation.
type EvaluatedItem struct {
	Item                Item
	Status              Status
	DaysLeft            int
	EffectiveWarnWindow time.Duration `json:"effective_warn_window,omitempty"`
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
// When an item specifies a positive Item.WarnWindow, that per-item duration
// overrides warnWindow; non-positive values fall back to the clamped call-level
// warnWindow. The resolved duration is recorded on EvaluatedItem.EffectiveWarnWindow.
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

	slices.SortStableFunc(report.Alerts, func(a, b Alert) int {
		if c := a.ExpiresAt.Compare(b.ExpiresAt); c != 0 {
			return c
		}
		return cmp.Compare(a.ItemID, b.ItemID)
	})

	compliant := report.VerifiedCount + report.ExpiringCount
	pct := (float64(compliant) / float64(report.Total)) * 100.0
	report.CompliancePct = math.Round(pct*100) / 100

	return report
}

// EvaluateByCategory groups items by trimmed Item.Category (defaulting empty or
// whitespace-only categories to DefaultCategory) and evaluates each group
// deterministically via Evaluate using a shared UTC reference timestamp and
// defaultWarnWindow. Per-item Item.WarnWindow overrides apply within each group.
// An empty input slice yields an empty map.
func EvaluateByCategory(items []Item, now time.Time, defaultWarnWindow time.Duration) map[string]Report {
	if len(items) == 0 {
		return make(map[string]Report)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	ref := now.UTC()

	grouped := make(map[string][]Item)
	for _, item := range items {
		cat := strings.TrimSpace(item.Category)
		if cat == "" {
			cat = DefaultCategory
		}
		grouped[cat] = append(grouped[cat], item)
	}

	reports := make(map[string]Report, len(grouped))
	for cat, group := range grouped {
		reports[cat] = Evaluate(group, ref, defaultWarnWindow)
	}

	return reports
}

// UpcomingWithin returns a defensive slice of StatusExpiring items from report
// whose remaining duration until ExpiresAt relative to report.EvaluatedAt is
// within [0, window], sorted by ExpiresAt ascending and then Item.ID ascending.
// Non-expiring items (including StatusExpired, StatusVerified, and StatusPending)
// and entries with nil or zero ExpiresAt are excluded. Returns an empty slice
// when window <= 0 or no items match.
func UpcomingWithin(report Report, window time.Duration) []EvaluatedItem {
	if window <= 0 || len(report.Items) == 0 {
		return make([]EvaluatedItem, 0)
	}

	ref := report.EvaluatedAt.UTC()
	if report.EvaluatedAt.IsZero() {
		ref = time.Now().UTC()
	}

	upcoming := make([]EvaluatedItem, 0, min(max(report.ExpiringCount, 0), len(report.Items)))
	for _, ev := range report.Items {
		if ev.Status != StatusExpiring || ev.Item.ExpiresAt == nil || ev.Item.ExpiresAt.IsZero() {
			continue
		}
		remaining := ev.Item.ExpiresAt.UTC().Sub(ref)
		if remaining < 0 || remaining > window {
			continue
		}
		expCopy := *ev.Item.ExpiresAt
		copied := ev
		copied.Item.ExpiresAt = &expCopy
		upcoming = append(upcoming, copied)
	}

	slices.SortStableFunc(upcoming, func(a, b EvaluatedItem) int {
		if c := a.Item.ExpiresAt.Compare(*b.Item.ExpiresAt); c != 0 {
			return c
		}
		return cmp.Compare(a.Item.ID, b.Item.ID)
	})

	return upcoming
}

func evaluateItem(item Item, ref time.Time, defaultWarnWindow time.Duration) EvaluatedItem {
	effectiveWindow := defaultWarnWindow
	if item.WarnWindow > 0 {
		effectiveWindow = item.WarnWindow
	}

	if item.ExpiresAt != nil {
		expCopy := *item.ExpiresAt
		item.ExpiresAt = &expCopy
	}

	if item.ExpiresAt == nil || item.ExpiresAt.IsZero() {
		return EvaluatedItem{
			Item:                item,
			Status:              StatusPending,
			DaysLeft:            0,
			EffectiveWarnWindow: effectiveWindow,
		}
	}

	exp := item.ExpiresAt.UTC()
	remaining := exp.Sub(ref)
	daysLeft := computeDaysLeft(remaining)

	if remaining <= 0 {
		return EvaluatedItem{
			Item:                item,
			Status:              StatusExpired,
			DaysLeft:            daysLeft,
			EffectiveWarnWindow: effectiveWindow,
		}
	}

	if remaining <= effectiveWindow {
		return EvaluatedItem{
			Item:                item,
			Status:              StatusExpiring,
			DaysLeft:            daysLeft,
			EffectiveWarnWindow: effectiveWindow,
		}
	}

	return EvaluatedItem{
		Item:                item,
		Status:              StatusVerified,
		DaysLeft:            daysLeft,
		EffectiveWarnWindow: effectiveWindow,
	}
}

func computeDaysLeft(remaining time.Duration) int {
	if remaining < 0 {
		return int(math.Floor(remaining.Hours() / 24))
	}
	return int(remaining / (24 * time.Hour))
}
