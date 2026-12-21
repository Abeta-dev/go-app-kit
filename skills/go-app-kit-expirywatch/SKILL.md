---
name: go-app-kit-expirywatch
description: "Evaluate document, certificate, and license expirations with deterministic statuses, soonest-first alerts, and compliance scores using github.com/abeta-dev/go-app-kit/expirywatch. Use when building renewal alerts or compliance dashboards."
---

# `go-app-kit/expirywatch` — Document & License Expiry Evaluator Subskill

Use this zero-dependency package to classify certificates, licenses, vendor agreements, and regulatory documents against a configurable warning window.

## 1. Core API (`Evaluate`, `Item`, `Report`, `Alert`, `Status`)

```go
import (
	"time"
	"github.com/abeta-dev/go-app-kit/expirywatch"
)

now := time.Now().UTC()
expSoon := now.Add(7 * 24 * time.Hour)

report := expirywatch.Evaluate([]expirywatch.Item{
	{
		ID:        "lic-101",
		OwnerName: "Abeta Platform Pvt Ltd",
		Category:  "licensing",
		DocType:   "software_license",
		ExpiresAt: &expSoon,
	},
}, now, 30*24*time.Hour)
```

- **Statuses**: `StatusVerified`, `StatusExpiring`, `StatusExpired`, and `StatusPending` (when `ExpiresAt == nil` or zero).
- **Outputs**: `Report.Items` (`[]EvaluatedItem` with `DaysLeft`), `Report.Alerts` (sorted soonest-first by expiration timestamp), counts (`VerifiedCount`, `ExpiringCount`, `ExpiredCount`, `PendingCount`), and `CompliancePct` (`0..100`).
- **Isolation Invariant**: Pure standard-library leaf package (zero sibling imports, zero `pgx`, zero `gin`, zero `go-fintech-india`, `100.0%` coverage).
