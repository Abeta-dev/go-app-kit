---
name: go-app-kit-privacy
description: "Build data-subject exports for GDPR Article 20 portability and DPDP Act 2023 section 11 access-summary requests (deterministic JSON/ZIP bundles with fail-closed secret-leak audit guards and MaxBytes caps) and legal-hold-aware ordered idempotent erasure pipelines using github.com/abeta-dev/go-app-kit/privacy. Use when implementing subject data downloads, secret-strip guards, legal hold checks, or multi-stage pseudonymization and hard deletion."
---

# `go-app-kit/privacy` — Data-Subject Export & Erasure Subskill

Use this pure standard-library leaf package (`0` external dependencies, `0` cross-sibling imports, `100.0%` coverage) to implement compliant subject data exports and legal-hold-protected idempotent erasure workflows.

> **DPDP scope**: The DPDP Act 2023 has no portability right. Under it, use the export to answer a data principal's request for a summary of the personal data you process (section 11) and the erasure orchestrator for correction and erasure requests (section 12). Grievance redressal (section 13) and nomination (section 14) are outside this package. Under GDPR, the export serves Article 20 portability.

## 1. Bounded Portability Export (`Exporter`, `SectionCollector`, `SectionFunc`)

```go
import "github.com/abeta-dev/go-app-kit/privacy"

exp, err := privacy.NewExporter(
	privacy.WithFormat(privacy.FormatZIP),                      // FormatJSON (default) or FormatZIP
	privacy.WithMaxBytes(25*1024*1024),                         // default DefaultMaxExportBytes (25 MiB)
	privacy.WithForbiddenKeys("totp_seed"),                     // additive on top of DefaultForbiddenKeys()
	privacy.WithValueRedactor(privacy.RedactSecretStringValues), // opt-in copy-on-write string-value redaction
	privacy.WithBudgetTruncation(truncateOversizedSections),    // opt-in deterministic slice shedding -> manifest.Truncated
	privacy.WithClock(clockFn),                                 // deterministic timestamps & ZIP headers
)
_ = exp.Register(privacy.NewSectionFunc("account", collectAccountFn))
_ = exp.Register(privacy.NewSectionFunc("orders", collectOrdersFn))

manifest, err := exp.Export(ctx, privacy.Subject{ID: "u-1", TenantID: "t-1"}, w)
```

- **Opt-In Pre-Audit Value Redaction & Fail-Closed Secret-Leak Audit Guard**: Streams every section directly through a `MaxBytes`-bounded `json.Encoder` (aborting oversized sections before full materialization and redacting raw marshal errors), optionally runs copy-on-write string-value redaction (`WithValueRedactor`, e.g., `RedactSecretStringValues` scrubbing embedded API keys and pasted PEM blocks to `RedactedPlaceholder` `"[REDACTED]"` while leaving object keys untouched), then deep-audits every serialized JSON token (nested maps, slices, arrays, duplicate keys, Unicode format/BiDi-smuggled keys, camelCase/snake_case/kebab-case/delimited `.:/` variants, expanded `DefaultForbiddenKeys()`, `WithForbiddenKeys`, and raw PEM private-key blocks in string values). Fails closed with `ErrSecretLeakDetected` using sanitized bounded paths without echoing secret values and before writing any bytes to `w`.
- **Deterministic Bounded Output, Opt-In Budget Truncation & Tenant Isolation**: Captures section names immutably at `Register` time (strict `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` ASCII slugs, case-insensitive deduplication via `ErrDuplicateSection`), supports `WithRequireTenant()` for fail-closed multi-tenant enforcement, caps raw and encoded bytes at `MaxBytes` (`ErrExportTooLarge`) with opt-in `WithBudgetTruncation(BudgetTruncator)` fallback (up to 8 bounded passes over registered section payloads, re-running value redaction and fail-closed secret auditing on every pass and setting `ExportManifest.Truncated = true`), and emits deterministic `FormatJSON` bundles (with embedded per-section digests) or `FormatZIP` archives (`manifest.json` + non-executable `0644` ZipSlip-guarded `sections/<name>.json`) returning `ExportManifest` (`SHA256`, `Bytes`, `Sections`, `Digests`, `ExportedAt`, `Truncated`).

## 2. Fail-Closed Legal Hold & Ordered Erasure (`ErasureOrchestrator`, `LegalHoldChecker`, `ErasureStep`)

```go
orch, err := privacy.NewErasureOrchestrator(
	privacy.WithErasureRequireTenant(),
	privacy.WithRequireLegalHoldChecker(),
	privacy.WithLegalHoldCheckers(disputeHoldChecker, taxRetentionChecker),
	privacy.WithOnStepComplete(checkpointHook),
	privacy.WithOnComplete(auditAndRevokeHook),
	privacy.WithErasureClock(clockFn),
)
_ = orch.RegisterStep(privacy.NewStepFunc("pseudonymize_messages", privacy.ModePseudonymize, pseudoFn))
_ = orch.RegisterStep(privacy.NewStepFunc("delete_preferences", privacy.ModeHardDelete, deletePrefsFn))

report, err := orch.Erase(ctx, privacy.Subject{ID: "u-1", TenantID: "t-1"})
```

- **Fail-Closed Tenant Binding, Locking & Legal Holds**: Optional `WithErasureRequireTenant()` and `WithRequireLegalHoldChecker()` enforce tenant and checker presence fail-closed; concurrent `Erase` calls for the same `(TenantID, ID)` serialize via a context-cancelable per-subject lock. Every `LegalHoldChecker` (`LegalHoldCheckFunc`) runs before ANY `ErasureStep`. Both `held == true` and any checker error halt execution immediately with `ErrLegalHoldActive` (sanitized reason, full `PendingSteps`) and zero mutating steps executed.
- **Partial Failure & Idempotent Retry**: Steps execute sequentially in registration order (`ModePseudonymize` / `ModeHardDelete`, case-insensitive uniqueness via `ErrDuplicateStep`). On step error, hook error, or cancellation, `Erase` halts cleanly and returns the persisted partial `ErasureReport` (`Steps` with `StepStatusSucceeded`/`StepStatusFailed`, `FailedStep`, `PendingSteps`, `TotalRows`, `Completed: false`) plus wrapped error for safe idempotent retry. `WithOnComplete` runs with cloned `Steps` only after every step succeeds and resets `Completed = false` on return if the hook fails.
- **Isolation Invariant**: Pure standard-library leaf package (zero sibling imports, zero `pgx`, zero `gin`, zero `go-fintech-india`, `100.0%` coverage).
