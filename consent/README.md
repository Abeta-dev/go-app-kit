# `consent`

Privacy-preserving broadcast acknowledgement and digital consent receipt primitives with salted IP hashing and audience response summarization.

---

## When to Use

- **Policy & Announcement Acknowledgements**: Record immutable acknowledgement receipts (`DecisionAcknowledged`) for organization-wide announcements.
- **Digital Consent Slips**: Capture explicit opt-in (`DecisionConsented`) or opt-out (`DecisionDeclined`) decisions with actor, subject, and resource attribution.
- **Privacy-Safe Telemetry**: Store keyed HMAC-SHA256 IP digests (`HMACIP`, with a secret key of 32+ random bytes) instead of raw client IP addresses (the older salted `HashIP` is deprecated because its digests can be reversed by trying every IPv4 address), and summarize engagement via `Summarize`.
- **Append-Only Purpose-Scoped Consent Ledger Folding**: Fold `LedgerEntry` transitions (`LedgerGranted`, `LedgerWithdrawn`, `LedgerRefused`) against `PurposePolicy` definitions via `FoldLedger` and `IsPurposeAllowed` to compute `EffectivePurpose` authorization and `StaleNotice` status.

---

## Usage Example

```go
package main

import (
	"fmt"

	"github.com/abeta-dev/go-app-kit/consent"
)

func main() {
	ipHash := consent.HashIP("203.0.113.10", "tenant-secret-salt")
	receipt, err := consent.NewReceipt(
		"org-123",
		"subj-456",
		"actor-789",
		"resource-policy-v2",
		consent.DecisionConsented,
		consent.WithIPHash(ipHash),
		consent.WithRemarks("Accepted updated terms"),
	)
	if err != nil {
		panic(err)
	}

	summary := consent.Summarize([]consent.Receipt{receipt}, 10)
	fmt.Printf("Response rate: %.2f%%\n", summary.ResponseRatePct)
}
```
