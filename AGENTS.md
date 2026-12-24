# `go-app-kit` — Agent Instructions (`AGENTS.md`)

`github.com/abeta-dev/go-app-kit` (`v0.25.0`, `Go 1.26.0`, **100.0% statement coverage**) is the production enterprise application and domain accelerator kit for Go (`1.26.0`+). It provides 15 core enterprise application infrastructure packages (plus `audit/pgstore`, `notifications/pgstore`, and `outbox/pgstore` PostgreSQL driver adapters and optional submodules `mongo`, `storage/s3`) built atop `github.com/abeta-dev/go-libs` (`v0.21.0`, 70 packages) and paired with statutory companion `github.com/abeta-dev/go-fintech-india` (`v0.16.0`, 31 domain files).

---

## 0. Mandatory Grounding Before Generation (Fixed Analysis Order)

Before generating, modifying, or reviewing any code in this repository, **follow this exact 6-step analysis order**:

1. **`AGENTS.md`** *(this file)* — Identify the matching package subskill, Module Code-Owner Agent, leaf-import isolation rules, and verification gates.
2. **Architecture Docs** — Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/VERSIONING.md`](docs/VERSIONING.md), and [`docs/adr/`](docs/adr/) to verify zero cross-sibling imports, dependency isolation tiers, and interface contracts.
3. **Flow Docs** — Read [`docs/FLOWS.md`](docs/FLOWS.md) to trace transactional outbox lease fencing, Chromium/pure-Go PDF pipelines, atomic `0600` `LocalStore` + HMAC presigning, OS `flock` `FileLeaseStore` scheduling, notifications, audit hash-chaining, and streaming CSV export.
4. **Pattern Docs (Package Subskills)** — Load the narrowest matching `skills/go-app-kit-*/SKILL.md` from Section 1 below (single source of truth for idiomatic patterns and options).
5. **CodeGraph & Symbol Index** — Consult [`docs/CODEGRAPH.md`](docs/CODEGRAPH.md) (AST dependency DAG and exported `file:line` symbol coordinates) and [`llms.txt`](llms.txt) — plus local `graphify-out/GRAPH_REPORT.md` when available — to pinpoint exact targets.
6. **Source Reads Only for Verification** — Open raw `.go` / `.sql` files **only** to verify exact signatures, edge cases, and tests for the specific targets identified in Steps 1–5 before editing.

---

## 1. Module & Subskill Routing

When working inside or consuming `go-app-kit`, load the subskill matching the target package:

| Package | Import Path | Subskill Path | Core Capability |
| :--- | :--- | :--- | :--- |
| **Umbrella** | `github.com/abeta-dev/go-app-kit` | `skills/go-app-kit/SKILL.md` | Cross-package composition, `go.work` setup, truth gates (`check_version.sh`, `check_coverage.sh`, `check_secrets.sh`, `check_leaf_imports.sh`, `check_deprecation.sh`, `check_tag_readiness.sh`, `check_submodules.sh`). |
| **`outbox`** | `github.com/abeta-dev/go-app-kit/outbox` (+ `outbox/pgstore`) | `skills/go-app-kit-outbox/SKILL.md` | Driver-agnostic, `pgx`-free transactional outbox (`RelayStore`, `Enqueuer`, `Rescheduler`, `NewMemoryStore`, `DeferUntil`/`AsDeferUntil`, `DedupeKey`, `Relay` + custom `BackoffFunc` & `Now` clock) and PostgreSQL adapter `outbox/pgstore` (`SELECT FOR UPDATE SKIP LOCKED`, `lease_token` fencing, nested `SAVEPOINT` tx safety, DDL `001`–`003`; legacy `NewPGStore`/`DBOperator`/`Store` removed in `v0.18.0`). |
| **`pdf`** | `github.com/abeta-dev/go-app-kit/pdf` | `skills/go-app-kit-pdf/SKILL.md` | HTML-to-PDF & plain-text compilation (`Renderer`, `NewChromiumRenderer`, `NewPureGoRenderer`, `WithPureGoPageNumbers`, `RenderLines`, legacy `NewWkhtmlRenderer`, `GenerateFromTemplate`, `GSTInvoiceTemplate`, `ReceiptTemplate`). |
| **`notifications`** | `github.com/abeta-dev/go-app-kit/notifications` (+ `notifications/pgstore`) | `skills/go-app-kit-notifications/SKILL.md` | Multi-channel notification broker (`Broker`, `SendWithFallback`, `SendAsync`, 24h cascade router `EvaluateCascade` / `EvaluateCascadeWithPush`, recipient-timezone `QuietHours` + `IsQuietIn`/`NextAllowedTimeIn`, pure-stdlib Web Push RFC 8291/8292 `NewWebPushSender` + `ValidateWebPushSubscription` P-256 curve validation + `SanitizePushAssetURL` fail-closed raster push asset URL sanitization (IP/RFC 1123 host, raw+decoded path & fallback validation), FCM HTTP v1 `NewFCMSender`, direct APNs HTTP/2 `.p8` `NewAPNSSender`, `PushDispatcher` + `DispatchWithOptions` (`WithPushRecipientTimezone`, `WithDispatchTimezone`, `WithDispatchQuietHours`) + `WithPushAPNS` + `PushDevice.ConsentVersion` + `PushDeviceStore`/`ValidatePushDevice` + PostgreSQL adapter `notifications/pgstore` & `notifications/ddl/001_push_devices.sql`, SMTP Email, Brevo Email `NewBrevoSender`, Resend HTTP Email `NewResendSender` + `WithDefaultHeaders`/`ResendTag`/`SendWithResult`/`*ProviderError`, WhatsApp Cloud API text & templates, Indian DLT SMS, Slack, HMAC-SHA256 Webhooks & Standard Webhooks/Svix `NewStandardWebhookVerifier` + `VerifyAndParseResendWebhook`). |
| **`audit`** | `github.com/abeta-dev/go-app-kit/audit` (+ `audit/pgstore`) | `skills/go-app-kit-audit/SKILL.md` | `pgx`-free compliance audit trail (`Store`, `ChainLocker`, `NewRecorder`, `NewMemoryStore`, `audit/pgstore.NewStore`/`NewRecorder`/`WithAdvisoryLock`/`DecodeJSONMap`/`DecodeDiff`, `NewEvent`, `ComputeDiff`, `ComputeHash`, `ComputeHashV2`, `ComputeHashForVersion`, `ResolveEventHashes`, `ResolveHashVersion`, `VerifyChain`, `VerifyChainV2`, `VerifyChainAcrossEpochs`, `VerifyChainAcrossEpochsFrom`, `ChainVerification`, append-only trigger & advisory-lock DDL; legacy `NewPGRecorder`/`DBOperator` removed in `v0.18.0`). |
| **`export`** | `github.com/abeta-dev/go-app-kit/export` | `skills/go-app-kit-export/SKILL.md` | Low-memory streaming CSV exporter (`CSVStreamer[T]`, `RenderCSVBytes[T]`, `SanitizeCSVCell`, `SanitizeCSVRow`, `StreamHTTP[T]`, `StreamHTTPCompressed[T]`, `NegotiateEncoding`, UTF-8 BOM, hardened CWE-1236 formula-injection escaping). |
| **`storage`** | `github.com/abeta-dev/go-app-kit/storage` (+ `storage/storagetest`) | `skills/go-app-kit-storage/SKILL.md` | Zero-leak object storage & presigned URL engine (`Store`, `Copier`, `OptionCopier`, `CrossBucketCopier`, `OptionPresignGetter`, `LengthPresignPutter`, `OptionPresignPutter`, `PostPresigner`, `CopyOptions`, `CacheControl`, `NewLocalStore` atomic 0600 filesystem, `NewMemoryStore`, `MaxObjectBytes()`, dual-scope `NewScopedStore` with nil-receiver fail-closed `ErrNilStore` + zero-RAM/spooled `Promote` & scoped presign forwarding + `SupportsPresignPost`, `ValidateKey`, `SHA256Hex`, HMAC-SHA256 `PresignGet`, `PresignPut`, RFC 5987 attachment-safe `PresignGetWithOptions`, `VerifyPresignedURL`, `ErrInvalidSignature`, `ErrInvalidCacheControl`, `ErrUnsupportedOperation`, and zero-dep `storage/storagetest.RunStoreSuite`). |
| **`scheduler`** | `github.com/abeta-dev/go-app-kit/scheduler` | `skills/go-app-kit-scheduler/SKILL.md` | Distributed & local OS flock/PID lease-fenced periodic job runner (`Scheduler`, `NewScheduler`, `LeaseStore`, `LeaseRenewer`, `WithJitter`, `WithLeaseRenewInterval`, `WithReleaseOnComplete`, `NewFileLeaseStore`, `NewMemoryLeaseStore`, `Register`, `RunOnce`, `Start`). |
| **`expirywatch`** | `github.com/abeta-dev/go-app-kit/expirywatch` | `skills/go-app-kit-expirywatch/SKILL.md` | Zero-dependency document, certificate, and license expiry evaluator (`Evaluate`, `Item`, `Report`, `Alert`, `Status`, `CompliancePct`). |
| **`consent`** | `github.com/abeta-dev/go-app-kit/consent` | `skills/go-app-kit-consent/SKILL.md` | Privacy-preserving broadcast acknowledgement, digital consent receipts, and append-only purpose-scoped consent ledger folding (`NewReceipt`, `HashIP`, `Summarize`, `Decision`, `ValidateDecision`, `FoldLedger`, `IsPurposeAllowed`, `LedgerEntry`, `PurposePolicy`, `EffectivePurpose`). |
| **`dataport`** | `github.com/abeta-dev/go-app-kit/dataport` | `skills/go-app-kit-dataport/SKILL.md` | Staged CSV data-migration and ingestion engine atop `go-libs/csvimport` and `go-libs/fsm` (`Engine[T]`, `NewEngine`, `DryRun`, `Commit`, `Rollback`, `NewLifecycleMachine`, `JobStore`, `NewMemoryJobStore`, `RowException`, `Job`, `Status`). |
| **`avscan`** | `github.com/abeta-dev/go-app-kit/avscan` | `skills/go-app-kit-avscan/SKILL.md` | Zero-dependency pluggable malware/antivirus scanner (`Scanner`, `Result`, `ClamAVScanner`, `NewClamAVScanner` over TCP & Unix sockets `zPING`/`zINSTREAM`, `sync.Pool` frame buffers, early-verdict fail-closed enforcement, bounded `NoopScanner`, `FuncScanner`, `WithMaxBytes`, `WithFailOpen`, `context.AfterFunc` immediate cancellation). |
| **`linkpreview`** | `github.com/abeta-dev/go-app-kit/linkpreview` | `skills/go-app-kit-linkpreview/SKILL.md` | SSRF-hardened OpenGraph, Twitter Card, and HTML link metadata fetcher atop `go-libs/urlguard` (`Fetcher`, `HTTPFetcher`, `NewFetcher`, `CachedFetcher`, `NewCachedFetcher`, `Preview`, `WithDialFunc`, `WithSkipHosts`, `WithHostPolicy`, `SanitizePreview`, `ExtractFirstURL`, DNS-rebinding-resistant dialer including hardened `WithHTTPClient`, redirect credential stripping & host-policy enforcement, state-aware bounded `</head>` scanning, BiDi/control-char text sanitization, and extracted URL re-validation). |
| **`lgtmclient`** | `github.com/abeta-dev/go-app-kit/lgtmclient` | `skills/go-app-kit-lgtmclient/SKILL.md` | SSRF-hardened LGTM observability stack health prober, PromQL/LogQL/Alertmanager query client, and `node_exporter` + Linux procfs host metrics reader atop `go-libs/urlguard` (`New`, `Client`, `Endpoints`, `WithAllowPrivateNetworks`, `WithCacheTTL`, `WithMaxResponseBytes`, `WithProcRoot`, `ProbeStack`, `QueryPrometheusInstant`, `QueryLokiLogs`, `ActiveAlerts`, `ReadHostStats`). |
| **`upload`** | `github.com/abeta-dev/go-app-kit/upload` | `skills/go-app-kit-upload/SKILL.md` | Generic staged secure upload pipeline atop `go-libs/fileguard` (`Pipeline`, `NewPipeline`, `Stage`, `Complete`, `ScanWorker`, `NewScanWorker`, `ProcessScan`, `GCWorker`, `NewGCWorker`, `RunOnce`, `Delete`, `Store`, `MemoryStore`, `ObjectStore`, `PostPresigner`, `AVScanner`, `LegalHoldChecker`, R2-safe POST/PUT presigning fallback, TOCTOU-safe SHA-256 promotion, optional `MetadataStripper` & `ScanEnqueuer`, and fail-closed antivirus scanning & legal-hold GC). |
| **`privacy`** | `github.com/abeta-dev/go-app-kit/privacy` | `skills/go-app-kit-privacy/SKILL.md` | Zero-dependency DPDP/GDPR data portability exporter (`Exporter`, `NewExporter`, `SectionCollector`, `SectionFunc`, `FormatJSON`/`FormatZIP`, `WithMaxBytes`, `WithForbiddenKeys`/`DefaultForbiddenKeys` fail-closed JSON secret-leak audit guard, `ExportManifest`) and legal-hold-aware ordered idempotent erasure orchestrator (`ErasureOrchestrator`, `NewErasureOrchestrator`, `LegalHoldChecker`/`LegalHoldCheckFunc`, `ErasureStep`/`StepFunc`, `ModePseudonymize`/`ModeHardDelete`, `WithOnStepComplete`, `WithOnComplete`, `ErasureReport`). |
| **`mongo`** *(optional submodule)* | `github.com/abeta-dev/go-app-kit/mongo` | `skills/go-app-kit-mongo/SKILL.md` | Separate Go module (`mongo-driver/v2`, zero `pgx/v5`, root stays driver-free): MongoDB `LeaseStore` (`scheduler.LeaseStore` + `LeaseRenewer`), `OutboxStore` (`outbox.RelayStore`/`Enqueuer`/`Rescheduler`, lease fencing, `DedupeKey` coalescing, `EnqueueCoalesceAppend`, `CancelPendingBy*` with serialized BSON validation, `OldestDuePendingAt`), append-only `AuditStore` (`audit.Store` + `audit.TailLoader`, `LastTail`, `AppendWithRetry`, reverse-chronological `ListFiltered` with UTC `From`/`To` bounds & ReDoS-safe `Query` search), `RevocationStore` (`revocation.Backend` + `SubjectRevocationStore`), `RuntimeSettingsStore` (`runtimesettings.Source` + CRUD + CAS `SetIfVersion` + secret-redacted `String`/`GoString`), `OAuthStateStore` (`oauthstate.StateStore`, SHA-256 server-`$$NOW` single-use TTL with `$type: "date"` guard and unified `oauthstate` sentinels), `CacheEpochStore` (`cacheepoch.Store`, atomic `$inc` + `$currentDate` global/user counters with unified `cacheepoch.ErrEmptyUserID`), `FeatureFlagStore`, `IdempotencyStore`, `Connect`/`Ping` (`WithTimeout`, `WithNilSliceAsEmpty`), `MetricsMonitor` (incl. `PoolClearedTotal`), `IsDuplicateKey`, `IsNotFound`, `Ensure*Indexes`. Gate: `scripts/check_submodules.sh`. |
| **`storage/s3`** *(optional submodule)* | `github.com/abeta-dev/go-app-kit/storage/s3` | `skills/go-app-kit-storage-s3/SKILL.md` | Separate Go module (`minio-go/v7`, root stays SDK-free): S3/R2/MinIO `Store` (`storage.Store` + `storage.Copier` + `storage.OptionCopier` + `storage.CrossBucketCopier` + `storage.DefaultCacheControlProvider` + `storage.OptionPresignGetter` + `storage.LengthPresignPutter` + `storage.OptionPresignPutter` + `storage.PostPresigner` via aliased `PresignedRequest`/`PresignPutOptions`/`PresignedPost` & `CopyObject`, unified `ErrInvalidCacheControl`, `CacheControl` on `PutWithOptions`/`CopyWithOptions`/`CopyFrom`, opt-in 1-RPC `WithIdempotentDelete`, `WithPresignURLRewriter`, `IsR2Endpoint`/`SupportsPresignPost`, `Ping`/`EnsureBucket`, `MaxObjectBytes()`, streaming/spill `Put`, `ErrInvalidMetadata`), fail-closed TLS `NewClient` (`InsecureHTTP`), browser-safe SigV4 `PresignPutWithOptions` / `PresignPutWithLength`, `PresignPost` (AWS/MinIO; use `PresignPutWithLength`/`PresignPutWithOptions` on R2), RFC 5987 `PresignGetWithOptions`, tenant-prefixed dual-bucket `NewScopedStore`. Gate: `scripts/check_submodules.sh` (`100.0%` offline coverage). |

---

## 2. Module Code-Owner Agents & Automated PR Review

Every file and package in `go-app-kit` is governed by one of **17 Module Code-Owner Agents** defined in [`.github/CODEOWNERS`](.github/CODEOWNERS) and [`.github/module-agents.json`](.github/module-agents.json), paired with its companion skill in `skills/*/SKILL.md` and enforced automatically on every PR via [`.github/workflows/module-agent-review.yml`](.github/workflows/module-agent-review.yml) and [`./scripts/module_agent_review.sh`](scripts/module_agent_review.sh):

| Module Code-Owner Agent | Companion Skill | Owned Modules / Scope |
| :--- | :--- | :--- |
| **`@go-app-kit-audit-agent`** | [`skills/go-app-kit-audit/SKILL.md`](skills/go-app-kit-audit/SKILL.md) | `/audit/`, `/audit/pgstore/` |
| **`@go-app-kit-outbox-agent`** | [`skills/go-app-kit-outbox/SKILL.md`](skills/go-app-kit-outbox/SKILL.md) | `/outbox/`, `/outbox/pgstore/` |
| **`@go-app-kit-notifications-agent`** | [`skills/go-app-kit-notifications/SKILL.md`](skills/go-app-kit-notifications/SKILL.md) | `/notifications/`, `/notifications/pgstore/` |
| **`@go-app-kit-pdf-agent`** | [`skills/go-app-kit-pdf/SKILL.md`](skills/go-app-kit-pdf/SKILL.md) | `/pdf/` |
| **`@go-app-kit-export-agent`** | [`skills/go-app-kit-export/SKILL.md`](skills/go-app-kit-export/SKILL.md) | `/export/` |
| **`@go-app-kit-storage-agent`** | [`skills/go-app-kit-storage/SKILL.md`](skills/go-app-kit-storage/SKILL.md) / [`skills/go-app-kit-storage-s3/SKILL.md`](skills/go-app-kit-storage-s3/SKILL.md) | `/storage/`, `/storage/storagetest/`, `/storage/s3/` |
| **`@go-app-kit-scheduler-agent`** | [`skills/go-app-kit-scheduler/SKILL.md`](skills/go-app-kit-scheduler/SKILL.md) | `/scheduler/` |
| **`@go-app-kit-expirywatch-agent`** | [`skills/go-app-kit-expirywatch/SKILL.md`](skills/go-app-kit-expirywatch/SKILL.md) | `/expirywatch/` |
| **`@go-app-kit-consent-agent`** | [`skills/go-app-kit-consent/SKILL.md`](skills/go-app-kit-consent/SKILL.md) | `/consent/` |
| **`@go-app-kit-dataport-agent`** | [`skills/go-app-kit-dataport/SKILL.md`](skills/go-app-kit-dataport/SKILL.md) | `/dataport/` |
| **`@go-app-kit-avscan-agent`** | [`skills/go-app-kit-avscan/SKILL.md`](skills/go-app-kit-avscan/SKILL.md) | `/avscan/` |
| **`@go-app-kit-linkpreview-agent`** | [`skills/go-app-kit-linkpreview/SKILL.md`](skills/go-app-kit-linkpreview/SKILL.md) | `/linkpreview/` |
| **`@go-app-kit-lgtmclient-agent`** | [`skills/go-app-kit-lgtmclient/SKILL.md`](skills/go-app-kit-lgtmclient/SKILL.md) | `/lgtmclient/` |
| **`@go-app-kit-upload-agent`** | [`skills/go-app-kit-upload/SKILL.md`](skills/go-app-kit-upload/SKILL.md) | `/upload/` |
| **`@go-app-kit-privacy-agent`** | [`skills/go-app-kit-privacy/SKILL.md`](skills/go-app-kit-privacy/SKILL.md) | `/privacy/` |
| **`@go-app-kit-mongo-agent`** | [`skills/go-app-kit-mongo/SKILL.md`](skills/go-app-kit-mongo/SKILL.md) | `/mongo/` |
| **`@go-app-kit-platform-governance-agent`** | [`skills/go-app-kit/SKILL.md`](skills/go-app-kit/SKILL.md) | `/examples/`, `/.github/`, `/scripts/`, `/docs/`, `/skills/`, `/AGENTS.md`, `/README.md`, `/CHANGELOG.md`, `/llms.txt`, `/go.mod`, `/go.sum` |

Run the Module Code-Owner Agent review locally against any branch or PR diff:

```bash
./scripts/module_agent_review.sh --base origin/main --head HEAD
```

### GitHub Copilot Custom Agents & Fork-Safe Workflow Automation

- **Repository & Scoped Instructions**: [`.github/copilot-instructions.md`](.github/copilot-instructions.md) plus path-scoped rules in [`.github/instructions/go.instructions.md`](.github/instructions/go.instructions.md), [`.github/instructions/docs.instructions.md`](.github/instructions/docs.instructions.md), and [`.github/instructions/workflows.instructions.md`](.github/instructions/workflows.instructions.md).
- **Custom Agents (`.github/agents/`)**: `pr-reviewer` (read-only PR review), `security-auditor` (read-only Go & supply-chain security audit), `docs-sync` (docs, `llms.txt`, CodeGraph & portal sync), and `go-module-engineer` (Go `1.26.0` module implementation & truth gates).
- **Copilot Setup Steps**: [`.github/workflows/copilot-setup-steps.yml`](.github/workflows/copilot-setup-steps.yml) pre-installs Go `1.26.0`, `golangci-lint`, `govulncheck`, and SHA-256-verified `impeccable`.
- **Maintainer-Gated `/ai-review`**: Comment `/ai-review` on a PR (or dispatch [`.github/workflows/ai-pr-review.yml`](.github/workflows/ai-pr-review.yml)) to publish an advisory sticky review (`<!-- abeta-ai-pr-review -->`). Fork-safe: verifies collaborator `admin`/`write` permission, checks out trusted `main` only (never PR/fork code), wraps read-only PR diffs in `<UNTRUSTED_PR_DATA>` delimiters, and never approves or merges PRs.
- **Zero-Secret Issue Triage**: [`.github/workflows/issue-triage.yml`](.github/workflows/issue-triage.yml) deterministically applies matching existing repository labels and posts grounding links (`AGENTS.md`, `llms.txt`, `docs/ARCHITECTURE.md`, `SECURITY.md`) with zero third-party actions or secrets.

---

## 3. Hard Invariants & Truth Gates

1. **No `india` Package**: The deprecated `go-app-kit/india` façade was removed in `v0.4.0`. Always import `github.com/abeta-dev/go-fintech-india` directly for GSTIN, PAN, Aadhaar, IFSC, UPI, and exact paise `Money` arithmetic.
2. **No `replace` Directives in `go.mod`**: `scripts/check_version.sh` rejects any `replace` directive in `go.mod`. For local multi-module work, run `make workspace-init` to use a parent `go.work`.
3. **Go Toolchain Baseline**: Enforced at Go `1.26.0`. Never write documentation referencing older Go versions.
4. **No Machine-Specific Paths**: Never include absolute home-directory paths in any `.md` file.
5. **Mandatory Verification Before Every Commit/Release**:
   ```bash
   ./scripts/test_bash_compat.sh
   ./scripts/module_agent_review.sh --base origin/main --head HEAD
   ./scripts/check_secrets.sh
   ./scripts/check_leaf_imports.sh
   ./scripts/check_deprecation.sh
   ./scripts/check_coverage.sh
   ./scripts/check_version.sh
   ./scripts/check_docs_guardrails.sh
   ./scripts/test_verify_release.sh
   go test -race ./...
   ```
   - **PR Docs, `llms.txt`, CodeGraph & Path-Agnostic Guardrails (`./scripts/check_docs_guardrails.sh`)**: Automatically invoked by `check_version.sh` on every PR to enforce byte-for-byte `llms.txt` ↔ `docs/llms.txt` parity, `vX.Y.Z` lock-step across all canonical docs/portal, live 15-core-package sync across `skills/go-app-kit-*/SKILL.md`, `.github/CODEOWNERS`, `.github/module-agents.json`, `scripts/check_leaf_imports.sh`, and `docs/CODEGRAPH.md`, and zero hardcoded local or home-directory paths across all tracked files.
   - **Secret Scanning Gate (`./scripts/check_secrets.sh`)**: Runs TruffleHog (`trufflehog git --only-verified --fail`) plus deterministic credential/token pattern checks across all tracked files (also invoked automatically by `./scripts/check_version.sh` and CI).
   - **Leaf-Import & Dependency Isolation Gate (`./scripts/check_leaf_imports.sh`)**: Verifies zero cross-package sibling imports across all 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`) and verifies via `go list -deps` and isolated temporary `go.mod` sandboxes that none of the 15 core packages ever pull `pgx`, `gin`, or `go-fintech-india` into a consumer's dependency graph or `go.sum`, and `audit/pgstore`, `notifications/pgstore`, and `outbox/pgstore` never pull `gin` or `go-fintech-india`.
   - **Strict Deprecation Window Gate (`./scripts/check_deprecation.sh` & [`docs/VERSIONING.md`](docs/VERSIONING.md))**: Enforces the strict `N + 2` Minor-Release Deprecation Window Contract (`// Deprecated: Since vX.Y.Z (remove in >= vA.B.C). Use <Replacement> instead.`) across all non-test `.go` files and verifies against the previous release tag in Git that no deprecated symbol is removed before `CHANGELOG.md` reaches `>= vA.B.C`.
   - **Coverage Gate (`./scripts/check_coverage.sh`)**: Enforces global statement coverage floor $\ge 88.0\%$ and per-package floor $\ge 75.0\%$, verifying **100.0%** statement coverage across all 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`), PostgreSQL adapter subpackages (`audit/pgstore`, `notifications/pgstore`, `outbox/pgstore`), and `examples/invoice_service`.
   - Every documented coverage percentage in `README.md` must match the exact `go tool cover -func=coverage.out` output.
- **Mandatory End-to-End PR Protocol (Every PR)**: For every PR, run full code/security/lint review (`golangci-lint`, `-race`, `100.0%` coverage), `/impeccable` (`impeccable detect --json docs/index.html` = `[]`), synchronize all relative `.md` docs, `SECURITY.md`, `llms.txt` ↔ `docs/llms.txt`, `docs/CODEGRAPH.md`, `docs/index.html`, and `skills/*/SKILL.md`, apply SemVer bump when shipping features/fixes/dependency updates, verify Release/Pages/proxy after merge, sync companion docs & GitHub About metadata, and rebuild local path-agnostic `graphify-out/` knowledge graphs.

### Ruthless PR Review & Go 1.26 Addon Skills

- **Core Ruthless PR Review Harness**: [`skills/abeta-ruthless-pr-review/SKILL.md`](skills/abeta-ruthless-pr-review/SKILL.md) — zero-leniency self-PR & external-PR audit across Architecture/Flow, SOLID, DRY, Cohesion, Footprint, Performance, Security, and Truth Gates.
- **Go 1.26 Stack Addon**: [`skills/abeta-review-addon-go/SKILL.md`](skills/abeta-review-addon-go/SKILL.md) — zero-alloc hot paths, context-cancelable locks, Depth-0 leaf isolation, `omitzero`, `100.0%` coverage, and strict `.golangci.yml` enforcement.
