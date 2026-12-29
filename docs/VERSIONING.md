# Versioning Policy, Leaf-Import Isolation & Deprecation Contract

This document defines the Semantic Versioning contract, the 15-Package Maturity & Leaf-Import Isolation Matrix, the automated **`N + 2` Minor-Release Deprecation Window Policy**, and the path to `v1.0.0` for `github.com/abeta-dev/go-app-kit` (current release: `v0.28.0`, toolchain baseline: `Go 1.26.0`).

---

## 1. Semantic Versioning Contract (`v0.28.0`)

`go-app-kit` adheres to [Semantic Versioning 2.0.0](https://semver.org/):

- **Current Published Release**: `github.com/abeta-dev/go-app-kit@v0.28.0` (built on `github.com/abeta-dev/go-libs` `v0.24.0` and paired with statutory companion `github.com/abeta-dev/go-fintech-india` `v0.17.0`).
- **Minor Releases (`v0.X.0`)**: Introduce new enterprise application capabilities, package enhancements, or scheduled removals of deprecated symbols whose `N + 2` minor-release deprecation window has elapsed.
- **Patch Releases (`v0.x.Y`)**: Strictly reserved for backward-compatible bug fixes, security hardening, and performance optimizations. Zero breaking API changes or symbol removals are permitted in patch releases.
- **Changelog Symbol Parity**: Enforced automatically on every commit by `./scripts/verify_changelog_symbols.sh` and `./scripts/check_version.sh`.

---

## 2. Strict `N + 2` Minor-Release Deprecation Window Policy

From Day 1, `go-app-kit` enforces a deterministic, machine-verified **`N + 2` Minor-Release Deprecation Window Contract** via [`./scripts/check_deprecation.sh`](../scripts/check_deprecation.sh):

1. **Mandatory Godoc Annotation Format**:
   Every deprecated symbol in non-test `*.go` source files must carry a standardized godoc annotation matching:
   ```go
   // Deprecated: Since vX.Y.Z (remove in >= vA.B.C). Use <Replacement> instead.
   ```
2. **Minimum 2-Minor-Release Window (`N + 2`)**:
   For any symbol deprecated in `vX.Y.Z` with target removal version `vA.B.C`, CI verifies:
   $$(A > X) \lor (A = X \land B \ge Y + 2)$$
   A symbol deprecated in `v0.7.0` cannot declare a removal target earlier than `v0.9.0`.
3. **Git Tag Continuity Enforcement**:
   `./scripts/check_deprecation.sh` compares `HEAD` against the previous release tag in Git. If a `// Deprecated: Since vX.Y.Z (remove in >= vA.B.C)` annotation existed in the prior release tag and is removed in `HEAD`, CI verifies that the current release version in [`CHANGELOG.md`](../CHANGELOG.md) is $\ge \text{vA.B.C}$. Premature symbol removal fails the CI build immediately.

### Active Deprecation Registry

| Symbol | Package | Annotation | Deprecated Since | Earliest Removal | Replacement |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `StatusFailed` | `outbox` | `// Deprecated: Since v0.1.0 (remove in >= v0.8.0). Use StatusDeadLetter instead.` | `v0.1.0` | `v0.8.0` | `outbox.StatusDeadLetter` |
| `HashIP` | `consent` | `// Deprecated: Since v0.27.0 (remove in >= v0.29.0). Use HMACIP instead.` | `v0.27.0` | `v0.29.0` | `consent.HMACIP` |

### Unreleased Migration Notes (`wkhtmltopdf` Removal & Keyed Audit Default)

- `pdf.WkhtmlRenderer` and `pdf.NewWkhtmlRenderer` (deprecated in `v0.8.0`, eligible in `>= v0.10.0`) were **removed**, together with the `github.com/SebastiaanKlippert/go-wkhtmltopdf` dependency. `pdf.Generate` without `WithRenderer` now uses the sandboxed `pdf.ChromiumRenderer`; pass `pdf.WithRenderer(pdf.NewPureGoRenderer())` on hosts without Chrome/Chromium.
- `audit.NewRecorder` and `audit/pgstore.NewRecorder` now fail with `audit.ErrHashKeyRequired` unless `audit.WithHashKey` (keyed `HashVersionV3`) or an explicit `audit.WithHashVersion(...)` / `pgstore.Config.HashVersion` is given. Pass `audit.WithHashVersion(audit.HashVersionV2)` to keep an existing unkeyed chain.

### `v0.18.0` Migration Notes (`pgx` Removal from Core `audit` & `outbox`)

- `audit.NewPGRecorder`, `audit.DBOperator`, `audit.Config`, `audit.Option`, `audit.WithTableName`, and `audit.WithSyncFallbackTimeout` (previously deprecated in `v0.14.0`, eligible in `>= v0.16.0`) were **removed in `v0.18.0`**. Replace with `github.com/abeta-dev/go-app-kit/audit/pgstore.NewRecorder` (or `audit.NewRecorder` with any `audit.Store`).
- `outbox.NewPGStore`, `outbox.DBOperator`, `outbox.Store`, `outbox.StoreOption`, `outbox.Dialect`, `outbox.DialectPostgres`, `outbox.WithDialect`, `outbox.WithTableName`, `outbox.WithLeaseDuration`, and `outbox.RelayConfig.Store` (previously deprecated in `v0.14.0`, eligible in `>= v0.16.0`) were **removed in `v0.18.0`**. Replace with `github.com/abeta-dev/go-app-kit/outbox/pgstore.NewStore` and `outbox.RelayConfig.RelayStore`.
- Core `audit` and `outbox` now have zero `pgx` transitive dependencies (enforced by `./scripts/check_leaf_imports.sh`). Root `go.mod` continues to list `github.com/jackc/pgx/v5` solely because `audit/pgstore`, `outbox/pgstore`, `examples/invoice_service`, and `outbox/pgstore/pgstore_integration_test.go` remain in the root module (splitting `pgstore` into nested `go.mod` submodules requires a published root release first).
- Audit chains migrating from v1 to v2 can keep persisted v1 rows untouched and verify the full timeline across the epoch boundary (including paginated compliance queries) using `audit.VerifyChainAcrossEpochs` and `audit.VerifyChainAcrossEpochsFrom(events, prev.LastHash, prev.FinalVersion)` (marking the first v2 row with authenticated `audit.MetadataHashEpochKey: audit.HashEpochV1ToV2`; any monotonic `HashVersion` downgrade fails with `audit.ErrHashVersionDowngrade`).

---

## 3. 15-Package Maturity & Leaf-Import Isolation Matrix

Every core package in `go-app-kit` is designed as an independent, self-contained leaf domain module. Enforced in CI by [`./scripts/check_leaf_imports.sh`](../scripts/check_leaf_imports.sh) and [`./scripts/check_coverage.sh`](../scripts/check_coverage.sh):

- **Gate 1 — Zero Cross-Package Sibling Coupling**: None of the 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`) may import any sibling `github.com/abeta-dev/go-app-kit/*` package across production, internal test, or external test files. Multi-package composition lives exclusively in reference applications such as `examples/invoice_service`.
- **Gate 2 — Heavy Dependency & Domain Isolation**: Verified via both `go list -deps` and isolated temporary `go.mod` consumer sandboxes (`go mod init` + `go mod edit -replace` + `go mod tidy`):
  - Importing any of the 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`) or `storage/storagetest` never drags PostgreSQL drivers (`github.com/jackc/pgx`), web frameworks (`github.com/gin-gonic/gin`), or Indian statutory primitives (`github.com/abeta-dev/go-fintech-india`) into a consumer's dependency graph or `go.sum`.
  - Importing PostgreSQL driver adapters (`audit/pgstore`, `notifications/pgstore`, or `outbox/pgstore`) never drags `github.com/gin-gonic/gin` or `github.com/abeta-dev/go-fintech-india` into a consumer's dependency graph or `go.sum`.

| Package | Maturity Tier | Measured Coverage | Sibling `go-app-kit` Imports | Forbidden Transitive Dependencies (`check_leaf_imports.sh`) | API Status & Production Guarantee |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **`audit`** (+ `audit/pgstore`) | **Stable** | **100.0%** | `0` | Core `audit`: Zero `pgx`, zero `gin`, zero `go-fintech-india` (`audit/pgstore`: zero `gin`, zero `go-fintech-india`) | Driver-agnostic compliance audit trail (`Store`, `ChainLocker`, `NewRecorder`, `NewMemoryStore`, `audit/pgstore`), UUIDv7 monotonic ordering, canonical `UseNumber()` `ComputeHashV2`/`VerifyChainV2`/`VerifyChainAcrossEpochsFrom`, JSON `ComputeDiff`, append-only trigger & advisory-lock DDL. |
| **`export`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | Constant-memory RFC 4180 CSV streaming (`CSVStreamer[T]`, `RenderCSVBytes[T]`, `SanitizeCSVRow`, `StreamHTTP[T]`, `StreamHTTPCompressed[T]`, `NegotiateEncoding`), Brotli/Gzip pool hygiene, Excel UTF-8 BOM, hardened CWE-1236 formula-injection defense. |
| **`notifications`** (+ `notifications/pgstore`) | **Stable** | **100.0%** | `0` | Core `notifications`: Zero `pgx`, zero `gin`, zero `go-fintech-india` (`notifications/pgstore`: zero `gin`, zero `go-fintech-india`) | Multi-channel broker (`Send`, `SendWithFallback`, `SendAsync`), pure-stdlib RFC 8291/8292 Web Push (`NewWebPushSender`, `ValidateWebPushSubscription` P-256 curve validation), FCM HTTP v1 (`NewFCMSender`), direct APNs HTTP/2 `.p8` (`NewAPNSSender`), `PushDispatcher.DispatchWithOptions` (4-level timezone precedence & per-call quiet hours), `PushDevice.ConsentVersion`, PostgreSQL `notifications/pgstore`, recipient-timezone `QuietHours` (`IsQuietIn`/`NextAllowedTimeIn`), 24h cascade router, SMTP, Brevo v3, Resend HTTP API (`ResendTag`, `SendWithResult`, PII-free `*ProviderError`), WhatsApp Cloud API, Indian DLT SMS, Slack, and HMAC-SHA256 + Standard Webhooks / Svix verification (`StandardWebhookVerifier`). |
| **`outbox`** (+ `outbox/pgstore`) | **Stable** | **100.0%** | `0` | Core `outbox`: Zero `pgx`, zero `gin`, zero `go-fintech-india` (`outbox/pgstore`: zero `gin`, zero `go-fintech-india`) | Driver-agnostic transactional outbox (`RelayStore`, `Enqueuer`, `Rescheduler`, `MemoryStore`, `NormalizeEvent`, `DeferUntil`, `DedupeKey`, `Relay`) and PostgreSQL `outbox/pgstore` (`SELECT FOR UPDATE SKIP LOCKED`, UUID `lease_token` fencing, full-jitter exponential backoff). |
| **`pdf`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | Pluggable `Renderer` (`NewChromiumRenderer` headless Chromium with loopback SSRF guard, `NewPureGoRenderer` zero-dep PDF 1.4 with `RenderLines` & page numbers; sandboxed Chromium is the default), bounded concurrency semaphore, and embedded GST Tax Invoice & Receipt templates. |
| **`storage`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | Zero-leak object storage (`Store`, `CacheControl`, `Copier`, `OptionCopier`, `CrossBucketCopier`, `NewLocalStore` atomic 0600 filesystem, `NewMemoryStore`, dual-scope `NewScopedStore` + zero-RAM same-store/cross-bucket `Promote`, `ValidateKey`), SHA-256 content digests, bounded size limits, and attachment-safe HMAC-SHA256 presigned URLs returning `ErrInvalidSignature` on invalid signatures. |
| **`scheduler`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | Distributed & local OS flock/PID lease-fenced periodic job scheduler (`Scheduler`, `LeaseStore`, `LeaseRenewer`, `WithJitter`, `WithLeaseRenewInterval`, `WithReleaseOnComplete`, `NewFileLeaseStore`, `NewMemoryLeaseStore`) with panic recovery and graceful in-flight draining. |
| **`expirywatch`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | Zero-dependency document, certificate, and license expiry evaluator (`Evaluate`, `EvaluateByCategory`, `UpcomingWithin`, `DefaultCategory`, `Item.WarnWindow`, `EvaluatedItem.EffectiveWarnWindow`, `Report`, `Alert`, `Status`, `CompliancePct`). |
| **`consent`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | Broadcast acknowledgement, DPDP/GDPR digital consent receipts (`NewReceipt`, `HMACIP`, `Summarize`, `Decision`, `ValidateDecision`), and append-only ledger folding (`FoldLedger`, `IsPurposeAllowed`). |
| **`dataport`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | Staged CSV data-migration and ingestion engine atop `go-libs/csvimport` and `go-libs/fsm` (`Engine[T]`, `NewEngine`, `DryRun`, `Commit`, `Rollback`, `NewLifecycleMachine`, `JobStore`, `NewMemoryJobStore`, `RowException`, `Job`, `Status`). |
| **`avscan`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | Zero-dependency pluggable malware/antivirus scanner (`Scanner`, `ClamAVScanner`, `NewClamAVScanner` over TCP `zPING`/`zINSTREAM`, `NoopScanner`, `FuncScanner`, fail-closed defaults, `context.AfterFunc` immediate cancellation). |
| **`linkpreview`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | SSRF-hardened OpenGraph, Twitter Card, and HTML link metadata fetcher atop `go-libs/urlguard` (`Fetcher`, `HTTPFetcher`, `NewFetcher`, `Preview`, DNS-rebinding-safe dialer, redirect credential stripping, bounded `</head>` scanning, and extracted URL re-validation). |
| **`lgtmclient`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | SSRF-hardened LGTM stack health prober, PromQL/LogQL/Alertmanager query client, and `node_exporter` + Linux procfs host metrics reader atop `go-libs/urlguard` (`New`, `Client`, `Endpoints`, `ProbeStack`, `QueryPrometheusInstant`, `QueryLokiLogs`, `ActiveAlerts`, `ReadHostStats`). |
| **`upload`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | Staged secure upload pipeline atop `go-libs/fileguard` (`Pipeline`, `Stage`, `Complete`, `ScanWorker`, `GCWorker`, `MemoryStore`, R2-safe POST/PUT presigning, TOCTOU-safe SHA-256 promotion, fail-closed AV scanning & legal-hold GC). |
| **`privacy`** | **Stable** | **100.0%** | `0` | Zero `pgx`, zero `gin`, zero `go-fintech-india` | Zero-dependency data-subject exporter (GDPR Art. 20 portability, DPDP Act s.11 access summary) (`Exporter`, `SectionCollector`, `FormatJSON`/`FormatZIP`, fail-closed secret-leak audit guard, `MaxBytes` cap) and fail-closed legal-hold-aware ordered idempotent erasure orchestrator (`ErasureOrchestrator`, `LegalHoldChecker`, `ErasureStep`, `ModePseudonymize`/`ModeHardDelete`, post-erasure hooks). |

---

### Optional Adapter Submodule Versioning

Submodules under the repository (currently `mongo/` and `storage/s3/`) are independent Go modules released in lock-step with the root minor series but tagged with Go's nested-module convention: `mongo/vX.Y.Z` and `storage/s3/vX.Y.Z` (the root keeps `vX.Y.Z`). A submodule requires a published root release, so it never lags behind an API it consumes. The `N + 2` deprecation policy applies to submodule exports exactly as to root packages. Consumers add them explicitly: `go get github.com/abeta-dev/go-app-kit/mongo` or `go get github.com/abeta-dev/go-app-kit/storage/s3`.

## 4. Path to `v1.0.0`

`v1.0.0` marks a permanent backward-compatibility commitment under the Go module compatibility promise. Before cutting `v1.0.0`, all of the following gates must be satisfied:

1. **API Surface Stability**: All 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`) maintain **Stable** status with zero unscheduled breaking changes across at least two consecutive minor releases.
2. **Deprecation Queue Resolution**: Any deprecated symbol whose `remove in >= vA.B.C` target is $\le \text{v1.0.0}$ is cleanly retired in accordance with `./scripts/check_deprecation.sh`.
3. **100.0% Statement Coverage & Race-Free Concurrency**: Continuous **100.0%** statement coverage across all 15 core packages, PostgreSQL adapter subpackages (`audit/pgstore`, `notifications/pgstore`, `outbox/pgstore`), and `examples/invoice_service` under `go test -race ./...`.
4. **Zero-Drift Automated Governance**: 100% pass rate across `./scripts/test_bash_compat.sh`, `./scripts/check_secrets.sh`, `./scripts/check_leaf_imports.sh`, `./scripts/check_deprecation.sh`, `./scripts/check_version.sh`, `./scripts/check_coverage.sh`, and `./scripts/module_agent_review.sh`.
