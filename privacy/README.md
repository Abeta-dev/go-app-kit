# `privacy`

Data-subject export (GDPR Article 20 portability) with fail-closed secret-leak detection, and legal-hold-aware, ordered idempotent erasure orchestration.

The DPDP Act 2023 has no portability right. Under it, use the export to answer a data principal's request for a summary of the personal data you process (section 11) and the erasure orchestrator for correction and erasure requests (section 12). Grievance redressal (section 13) and nomination (section 14) are outside this package.

---

## When to Use

- **Data Portability Exports (`Exporter`)**: Collect named domain sections deterministically in registration order with optional `WithRequireTenant()` enforcement, stream-encode directly through hard `WithMaxBytes` caps (25 MiB default), optionally redact embedded secrets in string values copy-on-write before auditing (`WithValueRedactor`, `RedactSecretStringValues`, `RedactedPlaceholder`) while leaving object keys untouched, deep-audit serialized JSON against expanded forbidden secret keys (`DefaultForbiddenKeys` + `WithForbiddenKeys`, delimited `.:/` variants, and raw PEM private-key blocks), optionally shed oversized collection slices deterministically when output exceeds `MaxBytes` (`WithBudgetTruncation`, `BudgetTruncator`, setting `ExportManifest.Truncated = true`), and write atomic, deterministic JSON bundles (`FormatJSON` with embedded per-section digests) or ZIP archives (`FormatZIP` with `manifest.json` + non-executable `0644` ZipSlip-guarded `sections/<name>.json` entries) with SHA-256 checksums.
- **Legal-Hold-Aware Erasure (`ErasureOrchestrator`)**: Optionally enforce mandatory tenant binding (`WithErasureRequireTenant`) and required legal-hold checkers (`WithRequireLegalHoldChecker`), serialize concurrent runs per `(TenantID, ID)` via context-cancelable locks, evaluate all registered `LegalHoldChecker` guards fail-closed before any mutation runs, run ordered idempotent `ModePseudonymize` and `ModeHardDelete` steps, return persisted partial `ErasureReport` progress (`StepStatus`, `FailedStep`, `PendingSteps`) on failure for safe idempotent retry, and trigger post-erasure hooks (`WithOnStepComplete`, `WithOnComplete`).
- **Zero-Dependency Leaf Package**: Pure Go standard library (`0` external dependencies, `0` cross-sibling imports, `100.0%` statement coverage).

---

## Usage Example

```go
package main

import (
	"bytes"
	"context"
	"fmt"

	"github.com/abeta-dev/go-app-kit/privacy"
)

func main() {
	ctx := context.Background()
	subject := privacy.Subject{
		ID:          "user-123",
		TenantID:    "tenant-456",
		Kind:        "user",
		RequestedBy: "user-123",
		RequestID:   "req-789",
	}

	// 1. Bounded portability export with secret-leak audit guard.
	exporter, err := privacy.NewExporter(
		privacy.WithFormat(privacy.FormatZIP),
		privacy.WithMaxBytes(10*1024*1024),
		privacy.WithForbiddenKeys("totp_seed"),
	)
	if err != nil {
		panic(err)
	}
	_ = exporter.Register(privacy.NewSectionFunc("profile", func(ctx context.Context, s privacy.Subject) (any, error) {
		return map[string]any{"id": s.ID, "locale": "en-IN"}, nil
	}))

	var archive bytes.Buffer
	manifest, err := exporter.Export(ctx, subject, &archive)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Exported %d bytes (sha256=%s)\n", manifest.Bytes, manifest.SHA256)

	// 2. Fail-closed legal hold + ordered idempotent erasure.
	orchestrator, err := privacy.NewErasureOrchestrator(
		privacy.WithLegalHoldCheckers(privacy.LegalHoldCheckFunc(func(ctx context.Context, s privacy.Subject) (bool, string, error) {
			return false, "", nil
		})),
		privacy.WithOnComplete(func(ctx context.Context, report privacy.ErasureReport) error {
			fmt.Printf("Erased %d rows across %d steps\n", report.TotalRows, len(report.Steps))
			return nil
		}),
	)
	if err != nil {
		panic(err)
	}
	_ = orchestrator.RegisterStep(privacy.NewStepFunc("pseudonymize_threads", privacy.ModePseudonymize, func(ctx context.Context, s privacy.Subject) (int64, error) {
		return 3, nil
	}))
	_ = orchestrator.RegisterStep(privacy.NewStepFunc("delete_preferences", privacy.ModeHardDelete, func(ctx context.Context, s privacy.Subject) (int64, error) {
		return 1, nil
	}))

	report, err := orchestrator.Erase(ctx, subject)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Completed: %v\n", report.Completed)
}
```
