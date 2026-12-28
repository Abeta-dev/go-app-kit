---
name: go-app-kit-expirywatch
description: "Evaluate document, certificate, and license expirations with deterministic statuses, soonest-first alerts, and compliance scores using github.com/abeta-dev/go-app-kit/expirywatch. Use when building renewal alerts or compliance dashboards."
---

# `go-app-kit/expirywatch` — Document & License Expiry Evaluator Subskill

Use this zero-dependency package to classify certificates, licenses, vendor agreements, and regulatory documents against default or per-item warning windows, group reports by category, and filter expiring items due within a target horizon.

## 1. Core API (`Evaluate`, `EvaluateByCategory`, `UpcomingWithin`, `DefaultCategory`, `Item`, `EvaluatedItem`, `Report`, `Alert`, `Status`)

```go
import (
	"time"
	"github.com/abeta-dev/go-app-kit/expirywatch"
)

now := time.Now().UTC()
expSoon := now.Add(7 * 24 * time.Hour)
expLater := now.Add(45 * 24 * time.Hour)

items := []expirywatch.Item{
	{
		ID:        "lic-101",
		OwnerName: "Abeta Platform Pvt Ltd",
		Category:  "licensing",
		DocType:   "software_license",
		ExpiresAt: &expSoon,
	},
	{
		ID:         "cert-202",
		OwnerName:  "Abeta Platform Pvt Ltd",
		Category:   "security",
		DocType:    "iso_certificate",
		ExpiresAt:  &expLater,
		WarnWindow: 60 * 24 * time.Hour, // overrides call-level default when > 0
	},
}

report := expirywatch.Evaluate(items, now, 30*24*time.Hour)
dueSoon := expirywatch.UpcomingWithin(report, 14*24*time.Hour)
byCategory := expirywatch.EvaluateByCategory(items, now, 30*24*time.Hour)
```

- **Statuses**: `StatusVerified`, `StatusExpiring`, `StatusExpired`, and `StatusPending` (when `ExpiresAt == nil` or zero).
- **Per-Item Warn Windows**: Set `Item.WarnWindow > 0` to override the call-level default `warnWindow` (non-positive values fall back seamlessly). Every `EvaluatedItem` exposes the applied window in `EffectiveWarnWindow`.
- **Category Grouping**: `EvaluateByCategory(items, now, defaultWarnWindow)` trims `Item.Category`, defaults blank categories to `DefaultCategory` (`"uncategorized"`), and evaluates each group with a single shared UTC `EvaluatedAt` timestamp.
- **Windowed Filtering**: `UpcomingWithin(report, window)` returns a defensive, sorted (`ExpiresAt` ascending, then `Item.ID` ascending) slice of `StatusExpiring` items whose remaining time relative to `report.EvaluatedAt` is within `[0, window]` (excluding `StatusExpired`, `StatusVerified`, and `StatusPending`).
- **Outputs**: `Report.Items` (`[]EvaluatedItem` with `DaysLeft` and `EffectiveWarnWindow`), `Report.Alerts` (sorted soonest-first by expiration timestamp), counts (`VerifiedCount`, `ExpiringCount`, `ExpiredCount`, `PendingCount`), and `CompliancePct` (`0..100`).
- **Isolation Invariant**: Pure standard-library leaf package (zero sibling imports, zero `pgx`, zero `gin`, zero `go-fintech-india`, `100.0%` coverage).
