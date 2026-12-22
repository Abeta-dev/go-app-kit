# `privacy`

DPDP and GDPR data-subject portability exporter with fail-closed secret-leak detection and legal-hold-aware, ordered idempotent erasure orchestration.

---

## When to Use

- **Data Portability Exports (`Exporter`)**: Collect named domain sections deterministically in registration order, deep-audit serialized JSON against forbidden secret keys (`DefaultForbiddenKeys` + `WithForbiddenKeys`), enforce hard `WithMaxBytes` caps (25 MiB default), and write atomic, deterministic JSON bundles (`FormatJSON`) or ZIP archives (`FormatZIP` with `manifest.json` + sanitized `sections/<name>.json` entries) with SHA-256 checksums.
- **Legal-Hold-Aware Erasure (`ErasureOrchestrator`)**: Evaluate all registered `LegalHoldChecker` guards fail-closed (both `held == true` and checker errors block execution before any mutation runs), run ordered idempotent `ModePseudonymize` and `ModeHardDelete` steps, return partial `ErasureReport` progress on step failure for safe idempotent retry, and trigger post-erasure hooks (`WithOnStepComplete`, `WithOnComplete`) for audit logging, outbox cancellation, session revocation, or cache invalidation.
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
