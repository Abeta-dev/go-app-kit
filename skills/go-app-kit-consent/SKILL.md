---
name: go-app-kit-consent
description: "Record broadcast acknowledgements and DPDP/GDPR digital consent receipts with keyed HMAC-SHA256 IP hashing (HMACIP), notice-aware purpose ledger folding, and audience summaries using github.com/abeta-dev/go-app-kit/consent. Use when capturing policy opt-ins, consent slips, or announcement acknowledgement rates."
---

# `go-app-kit/consent` — Broadcast Acknowledgement & Digital Consent Ledger Subskill

Use this zero-dependency package to construct validated consent/acknowledgement receipts without storing raw client IP addresses.

## 1. Core API (`NewReceipt`, `HMACIP`, `Summarize`, `Decision`)

```go
import "github.com/abeta-dev/go-app-kit/consent"

ipHash := consent.HMACIP("203.0.113.10", ipHMACKey) // 32+ secret random bytes kept outside the DB
receipt, err := consent.NewReceipt(
	"org-123",
	"subj-456",
	"actor-789",
	"policy-v2",
	consent.DecisionConsented,
	consent.WithIPHash(ipHash),
	consent.WithRemarks("Accepted updated terms"),
)

summary := consent.Summarize([]consent.Receipt{receipt}, 100)
```

- **Decisions**: `DecisionAcknowledged`, `DecisionConsented`, `DecisionDeclined`, validated via `ValidateDecision`.
- **IP Hashing**: `HMACIP(ip, key)` returns `""` for a blank IP, a key shorter than `MinHMACIPKeyBytes` (32), or an all-zero key (checked in constant time), so an empty digest for a non-blank IP means the key is misconfigured. `HashIP` is deprecated.
- **Options**: `WithID`, `WithRemarks`, `WithIPHash`, `WithRecordedAt`.
- **Summaries**: `Summarize(receipts, totalAudience)` computes `AcknowledgedCount`, `ConsentedCount`, `DeclinedCount`, and `ResponseRatePct`.
- **Append-Only Ledger Folding**: `FoldLedger(policies, entries, currentNoticeVersion)` and `IsPurposeAllowedUnderNotice(policy, entries, currentNoticeVersion)` (denies consent given under an older notice) or `IsPurposeAllowed(policy, entries)` fold `LedgerEntry` transitions (`LedgerGranted`, `LedgerWithdrawn`, `LedgerRefused`) against `PurposePolicy` definitions into `EffectivePurpose` authorization states with fail-closed empty-policy handling and `StaleNotice` detection.
- **Isolation Invariant**: Pure standard-library leaf package (zero sibling imports, zero `pgx`, zero `gin`, zero `go-fintech-india`, `100.0%` coverage).
