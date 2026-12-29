---
name: go-app-kit
description: "Compose and maintain enterprise Go application workflows using github.com/abeta-dev/go-app-kit (outbox, pdf, notifications, audit, export, storage, scheduler, expirywatch, consent, dataport, avscan, linkpreview, lgtmclient, upload, privacy). Use when building transactional outboxes, GST PDF invoices, multi-channel notifications, compliance audit logs, streaming CSV exports, presigned object storage, lease-fenced job schedulers, expiry compliance evaluators, consent ledgers, staged CSV data migrations, ClamAV malware scanning, SSRF-hardened link previews, LGTM stack health probing/queries/host metrics, staged secure upload pipelines, data-subject exports (GDPR portability, DPDP access) & idempotent erasure pipelines, or running go-app-kit truth gates."
---

# `go-app-kit` — Enterprise Application Accelerator Skill

Use this umbrella skill when integrating `github.com/abeta-dev/go-app-kit` into a Go microservice or maintaining the `go-app-kit` repository. For deep package-level APIs and DDL schemas, load the dedicated subskill.

## 1. Subskill Routing Table

| Task / Domain | Subskill to Load | Path |
| :--- | :--- | :--- |
| Driver-agnostic & PostgreSQL (`outbox/pgstore`) transactional outbox, `SKIP LOCKED` polling, `DeferUntil` rescheduling, `DedupeKey` coalescing, lease fencing, custom `BackoffFunc` & `Now` clock, retry/dead-letter | `go-app-kit-outbox` | `skills/go-app-kit-outbox/SKILL.md` |
| HTML-to-PDF & plain-text compilation (`NewChromiumRenderer`, `NewPureGoRenderer`, `WithPureGoPageNumbers`, `RenderLines`, `WithNetworkAccess`, `WithJavaScript`; sandboxed Chromium is the default renderer), GST invoice & receipt templates (network fetches and JS blocked by default) | `go-app-kit-pdf` | `skills/go-app-kit-pdf/SKILL.md` |
| Multi-channel broker (`Send`, `SendWithFallback`, `SendAsync`), pure-stdlib Web Push RFC 8291/8292 (`ValidateWebPushSubscription` P-256 validation, `SanitizePushAssetURL`), FCM HTTP v1 (`webpush.notification` + `data.priority` default), direct APNs HTTP/2 `.p8`, `PushDispatcher.DispatchWithOptions` (`WithPushRecipientTimezone`, `WithDispatchTimezone`, `WithDispatchQuietHours`), `PushDevice.ConsentVersion`, PostgreSQL adapter `notifications/pgstore`, push-first 24h cascade router, recipient-timezone `QuietHours` (`IsQuietIn`/`NextAllowedTimeIn`), SMTP, Brevo, Resend (`NewResendSender`, `WithDefaultHeaders`, `SendWithResult`, `ResendTag`, `*ProviderError`, `VerifyAndParseResendWebhook`), WhatsApp, DLT SMS, Slack, HMAC & Standard Webhooks/Svix (`StandardWebhookVerifier`) | `go-app-kit-notifications` | `skills/go-app-kit-notifications/SKILL.md` |
| Driver-agnostic (`Store`, `NewMemoryStore`, `NewRecorder`) & range-partitioned PostgreSQL (`audit/pgstore`) audit logs, append-only triggers, JSON `ComputeDiff`, SHA-256 v2 hash chaining (`ComputeHashV2`/`VerifyChainV2`), keyed HMAC-SHA256 v3 (`WithHashKey`, `ComputeHashV3`, `VerifyChainV3`, `VerifyChainAcrossEpochsWithKeys`) & v1 legacy verification (`ComputeHash`/`VerifyChain`) | `go-app-kit-audit` | `skills/go-app-kit-audit/SKILL.md` |
| Low-memory streaming CSV export (`CSVStreamer[T]`, `RenderCSVBytes[T]`, `SanitizeCSVRow`, `StreamHTTP[T]`, `StreamHTTPCompressed[T]`, `NegotiateEncoding`), Brotli/Gzip HTTP compression, Excel UTF-8 BOM, hardened CWE-1236 escaping | `go-app-kit-export` | `skills/go-app-kit-export/SKILL.md` |
| Zero-leak object storage (`Store`, `CacheControl`, `Copier`, `OptionCopier`, `CrossBucketCopier`, `OptionPresignGetter`, `LengthPresignPutter`, `OptionPresignPutter`, `PostPresigner`, `NewLocalStore` atomic 0600 filesystem, `NewMemoryStore`, dual-scope `NewScopedStore` + zero-RAM/spooled `Promote` + `SupportsPresignPost`, `ValidateKey`), SHA-256 content digests, and RFC 5987 attachment-safe HMAC-SHA256 presigned `GET`/`PUT` URLs (`PresignGet`, `PresignPut`, `PresignGetWithOptions`, `VerifyPresignedURL`, `ErrInvalidSignature`, `ErrInvalidCacheControl`) | `go-app-kit-storage` | `skills/go-app-kit-storage/SKILL.md` |
| Distributed & local OS `flock`/PID lease-fenced periodic job scheduler (`Scheduler`, `NewScheduler`, `LeaseStore`, `ServerClockLeaseStore`, `LeaseRenewer`, `WithJitter`, `WithReleaseOnComplete`, `WithLeaseRenewInterval`, `NewFileLeaseStore`, `NewMemoryLeaseStore`, `Register`, `RunOnce`, `Start`) with panic recovery | `go-app-kit-scheduler` | `skills/go-app-kit-scheduler/SKILL.md` |
| Document, certificate, and license expiry evaluator (`Evaluate`, `EvaluateByCategory`, `UpcomingWithin`, `DefaultCategory`, `Item.WarnWindow`, `EvaluatedItem.EffectiveWarnWindow`, `Report`, `Alert`, `Status`) with soonest-first alerts & compliance score | `go-app-kit-expirywatch` | `skills/go-app-kit-expirywatch/SKILL.md` |
| Broadcast acknowledgement, DPDP/GDPR digital consent receipts (`NewReceipt`, `HMACIP`, `HashIP` deprecated since `v0.27.0`, `Summarize`, `Decision`), and append-only ledger folding (`FoldLedger`, `IsPurposeAllowed`) | `go-app-kit-consent` | `skills/go-app-kit-consent/SKILL.md` |
| Staged CSV data migration & reversible lifecycle FSM (`Engine[T]`, `NewEngine`, `DryRun`, `Commit`, `Rollback`, `NewLifecycleMachine`, `JobStore`, `MemoryJobStore`, `RowException`) | `go-app-kit-dataport` | `skills/go-app-kit-dataport/SKILL.md` |
| Zero-dependency pluggable malware/antivirus scanner (`Scanner`, `Result.FailedOpen`, `ClamAVScanner`, `NewClamAVScanner`, `zPING`/`zINSTREAM`, `NoopScanner`, `FuncScanner`, fail-closed defaults) | `go-app-kit-avscan` | `skills/go-app-kit-avscan/SKILL.md` |
| SSRF-hardened OpenGraph & HTML link metadata fetcher (`Fetcher`, `HTTPFetcher`, `NewFetcher`, `CachedFetcher`, `WithDialFunc`, `WithSkipHosts`, `WithHostPolicy`, `SanitizePreview`, `ExtractFirstURL`, `Preview`, `go-libs/urlguard` dial/redirect/extracted-URL sanitization) | `go-app-kit-linkpreview` | `skills/go-app-kit-linkpreview/SKILL.md` |
| SSRF-hardened LGTM observability stack health prober, PromQL/LogQL/Alertmanager query client, and `node_exporter` + Linux procfs host metrics reader (`New`, `Client`, `WithHeaders`, `ProbeStack`, `QueryPrometheusInstant`, `QueryLokiLogs`, `ActiveAlerts`, `ReadHostStats`) | `go-app-kit-lgtmclient` | `skills/go-app-kit-lgtmclient/SKILL.md` |
| Staged secure upload pipeline (`Pipeline`, `Stage`, `Complete`, `ScanWorker`, `GCWorker`, `MemoryStore`, `QuarantineCacheControl`, `ObjectStatter`, `CacheControlPresigner`, `CacheControlObjectStore`, `go-libs/fileguard` verification, R2-safe POST/PUT presigning, TOCTOU-safe promotion & scan SHA-256 verification, fail-closed legal-hold GC) | `go-app-kit-upload` | `skills/go-app-kit-upload/SKILL.md` |
| Data-subject export, GDPR Art. 20 portability / DPDP Act s.11 access summary (`Exporter`, `WithMaxBytes`, `WithRequireTenant`, opt-in `WithValueRedactor`/`RedactSecretStringValues`, opt-in `WithBudgetTruncation`/`BudgetTruncator`, streaming JSON/ZIP with secret-leak & PEM audit guard) and legal-hold-aware ordered idempotent erasure (`ErasureOrchestrator`, `WithErasureRequireTenant`, `WithRequireLegalHoldChecker`, `LegalHoldChecker`, `ErasureStep`, `StepStatus`) | `go-app-kit-privacy` | `skills/go-app-kit-privacy/SKILL.md` |
| Optional MongoDB adapter submodule (`mongo-driver/v2`: `LeaseStore` + `UsesServerClock`, `OutboxStore`, `AuditStore` + `ListFiltered`/`LastTail`, `PushDeviceStore` + `DeleteUserDevices`, `RevocationStore`, `RuntimeSettingsStore`, `OAuthStateStore`, `CacheEpochStore`, `FeatureFlagStore`, `IdempotencyStore`, `Connect`/`Ping`, `MetricsMonitor`) | `go-app-kit-mongo` | `skills/go-app-kit-mongo/SKILL.md` |
| Optional S3/R2/MinIO adapter submodule (`minio-go/v7`: `NewClient`, `Store`, `PresignPutWithOptions`/`PresignPost`/RFC 5987 `PresignGetWithOptions`, `WithPresignURLRewriter`, `IsR2Endpoint`, `Ping`/`EnsureBucket`, `NewScopedStore`) | `go-app-kit-storage-s3` | `skills/go-app-kit-storage-s3/SKILL.md` |
| Indian GSTIN, PAN, Aadhaar Verhoeff D5, IFSC, UPI, exact paise `Money` math | `go-fintech-india` | Companion module `github.com/abeta-dev/go-fintech-india` |

---

## 2. End-to-End Composition Pattern (Reference: `examples/invoice_service`)

When combining `go-app-kit` packages in a business transaction (e.g., issuing an invoice):

1. **Validate Statutory Inputs & Compute Exact Paise Math** via `github.com/abeta-dev/go-fintech-india`:
   - `fintech.ValidateGSTIN(buyerGSTIN)`, `fintech.ValidatePAN(pan)`
   - Compute CGST/SGST/IGST in integer paise (`fintech.Money`).
2. **Persist Domain State + Outbox Event in One Postgres Transaction** (`go-app-kit/outbox`):
   - `evt, err := outbox.NewEvent("Invoice", inv.ID, "InvoiceIssued", payload)`
   - `err = outboxStore.Insert(ctx, tx, *evt)`
3. **Record Compliance Audit Trail** (`go-app-kit/audit`):
   - `auditEvt := audit.NewEvent(ctx, "INVOICE_CREATE", "Invoice", inv.ID, nil, map[string]any{"invoice_id": inv.ID})`
   - `_ = recorder.RecordAsync(auditEvt)`
4. **Render GST Tax Invoice PDF & Archive with Presigned URL** (`go-app-kit/pdf` + `go-app-kit/storage`):
   - `pdfBuf, err := pdf.GenerateFromTemplate(pdf.GSTInvoiceTemplate, invoiceData, pdf.WithPageSize("A4"))`
   - `meta, err := objectStore.Put(ctx, storage.PutInput{Key: "invoices/" + inv.ID + ".pdf", ContentType: "application/pdf", Body: pdfBuf})`
   - `downloadURL, err := objectStore.PresignGet(ctx, meta.Key, 15*time.Minute)`
5. **Dispatch Multi-Channel Notification** (`go-app-kit/notifications`):
   - `err = broker.SendAsync(ctx, notifications.Message{...})`
6. **Stream Bulk CSV Reports & Run Lease-Fenced Periodic Jobs** (`go-app-kit/export` + `go-app-kit/scheduler`):
   - `err = export.StreamHTTP(w, "invoices.csv", columns, invoices)` (or `export.StreamHTTPCompressed(w, r, "invoices.csv", columns, invoices)` for RFC 9110 `br`/`gzip` negotiation)
   - `err = sched.Register(scheduler.JobConfig{Name: "gst-aging-snapshot", Interval: time.Hour, LeaseTTL: 55 * time.Minute, Fn: snapshotFn})`

---

## 3. Repository Maintenance & Truth-Gate Loop

Before finishing any code or documentation change inside `go-app-kit`, run this exact verification loop:

```bash
# 1. Run static Bash 3.2 compatibility guard (no mapfile/readarray allowed)
./scripts/test_bash_compat.sh

# 2. Run TruffleHog + deterministic secret scanning gate across all tracked files
./scripts/check_secrets.sh

# 2b. Run leaf-import sibling coupling & heavy dependency isolation gate
./scripts/check_leaf_imports.sh

# 2c. Run strict N+2 minor-release deprecation window gate (see docs/VERSIONING.md)
./scripts/check_deprecation.sh

# 3. Run statement coverage gate (verifies 100.0% coverage across all 15 core packages, PostgreSQL adapter subpackages, and examples/invoice_service)
./scripts/check_coverage.sh

# 4. Run version, symbol inventory, package count, secret scan, and coverage truth gate
./scripts/check_version.sh

# 5. Run release proxy verification unit tests
./scripts/test_verify_release.sh

# 6. Run race detector across all packages
go test -race ./...

# 7. Before tagging a release vX.Y.Z
make check-release-readiness TAG=vX.Y.Z
```

### Common Failure Modes & Fixes
- **Secret scan failure (`./scripts/check_secrets.sh`)**: Runs `trufflehog git file://. --only-verified --fail` (when installed) and deterministic regex checks for AWS keys, GitHub tokens, Slack tokens, Brevo keys (`xkeysib-` + 32+ chars), PEM private keys, and embedded database/Redis URL credentials. Never commit real credentials; use obvious short placeholders in docs/tests.
- **`CHANGELOG.md` symbol check fails**: `./scripts/verify_changelog_symbols.sh` verifies every backticked symbol under `### Added` against non-test `.go` files. Put CI/doc/dependency changes under `### Changed` or `### Fixed`, never under `### Added`.
- **Coverage mismatch in `README.md`**: `./scripts/check_coverage.sh` enforces `100.0%` statement coverage across all 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`), PostgreSQL adapter subpackages (`audit/pgstore`, `notifications/pgstore`, `outbox/pgstore`), plus `examples/invoice_service` and compares every package row and the global total in `README.md` against `go test -coverprofile=coverage.out ./...`. If statement coverage changes by even `0.1%`, update the table in `README.md` to match the measured numbers.
