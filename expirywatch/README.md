# `expirywatch`

Zero-dependency document, certificate, and license expiry evaluator producing deterministic status classifications, soonest-first renewal alerts, and organization-level compliance metrics.

---

## When to Use

- **Certificate & License Governance**: Track TLS certificates, vendor agreements, ISO attestations, and operating licenses against configurable warning thresholds.
- **Compliance Dashboards**: Compute aggregate valid-item compliance percentages (`CompliancePct`) alongside exact status breakdowns (`VerifiedCount`, `ExpiringCount`, `ExpiredCount`, `PendingCount`).
- **Renewal Alerting Pipelines**: Feed `Report.Alerts` (sorted soonest-first by expiration timestamp) directly into downstream notification or task dispatchers.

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

	report := expirywatch.Evaluate([]expirywatch.Item{
		{
			ID:        "lic-101",
			OwnerName: "Abeta Platform Pvt Ltd",
			Category:  "licensing",
			DocType:   "software_license",
			ExpiresAt: &expSoon,
		},
	}, now, 30*24*time.Hour)

	fmt.Printf("Compliance: %.2f%%, Alerts: %d\n", report.CompliancePct, len(report.Alerts))
}
```
