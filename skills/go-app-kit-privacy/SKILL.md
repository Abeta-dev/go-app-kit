---
name: go-app-kit-privacy
description: "Build DPDP/GDPR data-subject portability exports (deterministic JSON/ZIP bundles with fail-closed secret-leak audit guards and MaxBytes caps) and legal-hold-aware ordered idempotent erasure pipelines using github.com/abeta-dev/go-app-kit/privacy. Use when implementing subject data downloads, secret-strip guards, legal hold checks, or multi-stage pseudonymization and hard deletion."
---

# `go-app-kit/privacy` — DPDP/GDPR Data Portability & Erasure Subskill

Use this pure standard-library leaf package (`0` external dependencies, `0` cross-sibling imports, `100.0%` coverage) to implement compliant subject data exports and legal-hold-protected idempotent erasure workflows.

## 1. Bounded Portability Export (`Exporter`, `SectionCollector`, `SectionFunc`)

```go
import "github.com/abeta-dev/go-app-kit/privacy"

exp, err := privacy.NewExporter(
	privacy.WithFormat(privacy.FormatZIP),      // FormatJSON (default) or FormatZIP
	privacy.WithMaxBytes(25*1024*1024),         // default DefaultMaxExportBytes (25 MiB)
	privacy.WithForbiddenKeys("totp_seed"),     // additive on top of DefaultForbiddenKeys()
	privacy.WithClock(clockFn),                 // deterministic timestamps & ZIP headers
)
_ = exp.Register(privacy.NewSectionFunc("account", collectAccountFn))
_ = exp.Register(privacy.NewSectionFunc("orders", collectOrdersFn))

manifest, err := exp.Export(ctx, privacy.Subject{ID: "u-1", TenantID: "t-1"}, w)
```

- **Fail-Closed Secret-Leak Audit Guard**: Deep-audits every serialized JSON token (nested maps, slices, arrays, duplicate keys, Unicode format/BiDi-smuggled keys, camelCase/snake_case/kebab-case variants) against `DefaultForbiddenKeys()` (`password`, `password_hash`, `secret`, `client_secret`, `access_token`, `refresh_token`, `private_key`, `api_key`, `token_hash`, `csrf_secret`) plus `WithForbiddenKeys`. Fails closed with `ErrSecretLeakDetected` without echoing secret values and before writing any bytes to `w`.
- **Deterministic Bounded Output**: Captures section names immutably at `Register` time (strict `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` ASCII slugs, case-insensitive deduplication via `ErrDuplicateSection`), caps raw and encoded bytes at `MaxBytes` (`ErrExportTooLarge`), and emits deterministic `FormatJSON` bundles or `FormatZIP` archives (`manifest.json` + `sections/<name>.json`) returning `ExportManifest` (`SHA256`, `Bytes`, `Sections`, `Digests`, `ExportedAt`).

## 2. Fail-Closed Legal Hold & Ordered Erasure (`ErasureOrchestrator`, `LegalHoldChecker`, `ErasureStep`)

```go
orch, err := privacy.NewErasureOrchestrator(
	privacy.WithLegalHoldCheckers(disputeHoldChecker, taxRetentionChecker),
	privacy.WithOnStepComplete(checkpointHook),
	privacy.WithOnComplete(auditAndRevokeHook),
	privacy.WithErasureClock(clockFn),
)
_ = orch.RegisterStep(privacy.NewStepFunc("pseudonymize_messages", privacy.ModePseudonymize, pseudoFn))
_ = orch.RegisterStep(privacy.NewStepFunc("delete_preferences", privacy.ModeHardDelete, deletePrefsFn))

report, err := orch.Erase(ctx, privacy.Subject{ID: "u-1", TenantID: "t-1"})
```

- **Fail-Closed Legal Holds**: Every `LegalHoldChecker` (`LegalHoldCheckFunc`) runs before ANY `ErasureStep`. Both `held == true` and any checker error halt execution immediately with `ErrLegalHoldActive` (wrapping underlying errors when a checker fails) and zero mutating steps executed.
- **Partial Failure & Idempotent Retry**: Steps execute sequentially in registration order (`ModePseudonymize` / `ModeHardDelete`, case-insensitive uniqueness via `ErrDuplicateStep`). On step error, `Erase` halts cleanly and returns the partial `ErasureReport` (`Steps`, `TotalRows`, `Completed: false`) plus wrapped error for safe idempotent retry. `WithOnComplete` runs only after every step succeeds.
- **Isolation Invariant**: Pure standard-library leaf package (zero sibling imports, zero `pgx`, zero `gin`, zero `go-fintech-india`, `100.0%` coverage).
