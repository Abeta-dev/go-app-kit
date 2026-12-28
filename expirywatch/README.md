# `expirywatch`

Zero-dependency document, certificate, and license expiry evaluator producing deterministic status classifications, per-item warning windows, category-grouped reports, windowed upcoming-expiry filters, soonest-first renewal alerts, and organization-level compliance metrics.

---

## When to Use

- **Certificate & License Governance**: Track TLS certificates, vendor agreements, ISO attestations, and operating licenses against a default warning window or per-item `Item.WarnWindow` overrides (surfaced on `EvaluatedItem.EffectiveWarnWindow`).
- **Category-Level Compliance Dashboards**: Group items by trimmed `Item.Category` (defaulting blank categories to `DefaultCategory` `"uncategorized"`) via `EvaluateByCategory` to compute per-category `CompliancePct` and status breakdowns (`VerifiedCount`, `ExpiringCount`, `ExpiredCount`, `PendingCount`).
- **Windowed Renewal Alerting Pipelines**: Feed `Report.Alerts` (sorted soonest-first by expiration timestamp) or narrower `UpcomingWithin(report, window)` slices of `StatusExpiring` items directly into downstream notification or task dispatchers.

---

## Usage Example

```go
package main

import (
	"fmt"
	"time"

	"github.com/abeta-dev/go-app-kit/expirywatch"
)

func main() {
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
			WarnWindow: 60 * 24 * time.Hour, // per-item override longer than default 30d
		},
	}

	report := expirywatch.Evaluate(items, now, 30*24*time.Hour)
	dueThisFortnight := expirywatch.UpcomingWithin(report, 14*24*time.Hour)
	byCategory := expirywatch.EvaluateByCategory(items, now, 30*24*time.Hour)

	fmt.Printf("Compliance: %.2f%%, Alerts: %d, Due<=14d: %d, Categories: %d\n",
		report.CompliancePct, len(report.Alerts), len(dueThisFortnight), len(byCategory))
}
```
