# System Architecture & Design Blueprint — `go-app-kit` (`v0.28.0`)

> **Step 2 of the Mandatory Grounding Order** (`AGENTS.md` -> **`docs/ARCHITECTURE.md`** -> `docs/FLOWS.md` -> `skills/*/SKILL.md` -> `docs/CODEGRAPH.md` -> targeted source reads only for verification).

This document defines the package boundaries, dependency isolation matrix, Ports & Adapters contracts, and lifecycle invariants of `github.com/abeta-dev/go-app-kit` (`v0.28.0`, Go `1.26.0`, `100.0%` statement coverage).

---

## 1. Architectural Philosophy

`go-app-kit` sits in the **Application Infrastructure Layer** above `github.com/abeta-dev/go-libs` and alongside `github.com/abeta-dev/go-fintech-india`:

- **15 Independent Workflow Packages, Zero Cross-Sibling Coupling**: None of the 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`) may import any other sibling package inside `go-app-kit`.
- **Strict Dependency Isolation**: Enforced on every PR by `./scripts/check_leaf_imports.sh` via `go list -deps` and isolated temporary consumer `go.mod` sandboxes.
- **Ports & Adapters**: Every external boundary (`outbox.RelayStore`/`Enqueuer`/`Rescheduler`, `outbox.Publisher`, `audit.Store`/`Recorder`, `pdf.Renderer`, `notifications.Sender`, `notifications.PushDeviceStore`, `storage.Store`/`Copier`/`OptionCopier`/`CrossBucketCopier`/`VerifiedSHA256Store`/`DefaultCacheControlProvider`, `scheduler.LeaseStore`/`LeaseRenewer`, `dataport.JobStore`, `avscan.Scanner`, `linkpreview.Fetcher`, `upload.Store`/`ObjectStore`/`PostPresigner`/`ObjectStatter`/`CacheControlPresigner`/`CacheControlObjectStore`/`AVScanner`/`LegalHoldChecker`, `privacy.SectionCollector`/`LegalHoldChecker`/`ErasureStep`) is defined as a minimal Go interface with production (`audit/pgstore`, `notifications/pgstore`, `outbox/pgstore`, `avscan.ClamAVScanner`, `linkpreview.HTTPFetcher`) and zero-dependency in-memory/local implementations.
- **No `replace` Directives**: `go.mod` always resolves published versions (`github.com/abeta-dev/go-libs v0.24.0`, `github.com/abeta-dev/go-fintech-india v0.17.0`); local multi-module work uses a caller-owned `go.work`.
- **Strict `N + 2` Deprecation Contract**: Enforced by `./scripts/check_deprecation.sh` and [`docs/VERSIONING.md`](VERSIONING.md). Legacy `pdf.WkhtmlRenderer` / `pdf.NewWkhtmlRenderer` (deprecated in `v0.8.0`, remove in `>= v0.10.0`) were removed after `v0.28.0`, when the sandboxed `pdf.ChromiumRenderer` became the default renderer. Legacy `audit.NewPGRecorder` and `outbox.NewPGStore` (previously deprecated in `v0.14.0`) were retired in `v0.18.0`.

---

## 2. Package & Dependency Isolation Topology

```mermaid
flowchart TB
    subgraph "15 Independent Core Packages (Zero Cross-Sibling Imports, Zero pgx, Zero gin, Zero go-fintech-india)"
        direction LR
        Outbox["outbox\n(RelayStore + MemoryStore +\nRelay + NormalizeEvent)"]
        Audit["audit\n(Store + ChainLocker + SHA-256 v2\nHMAC v3 VerifyChainV3/WithKeys)"]
        PDF["pdf\n(ChromiumRenderer +\nPureGoRenderer + GST templates)"]
        Notif["notifications\n(Broker + WebPush/FCM/APNs +\nSMTP/Brevo/Resend/QuietHours/Webhook)"]
        Export["export\n(CSVStreamer[T] +\nBrotli/Gzip HTTP)"]
        Storage["storage\n(LocalStore 0600 + ScopedStore +\nPromote + HMAC Presign)"]
        Sched["scheduler\n(Scheduler + FileLeaseStore\nflock/PID + MemoryLeaseStore)"]
        Expiry["expirywatch\n(Evaluate + Alerts +\nCompliancePct)"]
        Consent["consent\n(NewReceipt + HashIP +\nSummarize)"]
        DataPort["dataport\n(Engine[T] + csvimport +\nFSM DryRun/Commit/Rollback)"]
        AVScan["avscan\n(Scanner + ClamAVScanner\nzPING/zINSTREAM + Noop/Func)"]
        LinkPrev["linkpreview\n(HTTPFetcher + urlguard SSRF +\nBounded O(n) OpenGraph Parser)"]
        LGTM["lgtmclient\n(ProbeStack + PromQL/LogQL/\nAlertmanager + HostStats)"]
        Upload["upload\n(Pipeline + fileguard + ScanWorker +\nLegal-Hold Fail-Closed GCWorker)"]
        Privacy["privacy\n(Exporter JSON/ZIP Secret Guard +\nLegalHold + Idempotent Erasure)"]
    end

    subgraph "Adapter & Contract Subpackages (Parent Package Only)"
        direction LR
        OutboxPG["outbox/pgstore\n(pgx/v5 SKIP LOCKED + Lease Fencing)"]
        AuditPG["audit/pgstore\n(pgx/v5 Advisory Lock + UseNumber JSONB)"]
        NotifPG["notifications/pgstore\n(pgx/v5 PushDeviceStore + Atomic Rebinding)"]
        StorageTest["storage/storagetest\n(Zero-Dep RunStoreSuite Contract)"]
    end
    OutboxPG --> Outbox
    AuditPG --> Audit
    NotifPG --> Notif
    StorageTest --> Storage

    Example["examples/invoice_service\n(Reference Composition: go-app-kit + go-fintech-india)"]
    Example -.composes.-> Outbox
    Example -.composes.-> OutboxPG
    Example -.composes.-> Audit
    Example -.composes.-> PDF
    Example -.composes.-> Storage
```

### Dependency Isolation Matrix (Enforced by `./scripts/check_leaf_imports.sh`)

| Package | Cross-Sibling Imports | `pgx/v5` | `gin` | `go-fintech-india` | Companion Skill |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`export`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-export/SKILL.md`](../skills/go-app-kit-export/SKILL.md) |
| **`pdf`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-pdf/SKILL.md`](../skills/go-app-kit-pdf/SKILL.md) |
| **`notifications`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-notifications/SKILL.md`](../skills/go-app-kit-notifications/SKILL.md) |
| **`notifications/pgstore`** | Parent `notifications` only | Allowed | Forbidden | Forbidden | [`skills/go-app-kit-notifications/SKILL.md`](../skills/go-app-kit-notifications/SKILL.md) |
| **`storage`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-storage/SKILL.md`](../skills/go-app-kit-storage/SKILL.md) |
| **`scheduler`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-scheduler/SKILL.md`](../skills/go-app-kit-scheduler/SKILL.md) |
| **`expirywatch`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-expirywatch/SKILL.md`](../skills/go-app-kit-expirywatch/SKILL.md) |
| **`consent`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-consent/SKILL.md`](../skills/go-app-kit-consent/SKILL.md) |
| **`dataport`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-dataport/SKILL.md`](../skills/go-app-kit-dataport/SKILL.md) |
| **`avscan`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-avscan/SKILL.md`](../skills/go-app-kit-avscan/SKILL.md) |
| **`linkpreview`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-linkpreview/SKILL.md`](../skills/go-app-kit-linkpreview/SKILL.md) |
| **`lgtmclient`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-lgtmclient/SKILL.md`](../skills/go-app-kit-lgtmclient/SKILL.md) |
| **`upload`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-upload/SKILL.md`](../skills/go-app-kit-upload/SKILL.md) |
| **`privacy`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-privacy/SKILL.md`](../skills/go-app-kit-privacy/SKILL.md) |
| **`audit`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-audit/SKILL.md`](../skills/go-app-kit-audit/SKILL.md) |
| **`audit/pgstore`** | Parent `audit` only | Allowed | Forbidden | Forbidden | [`skills/go-app-kit-audit/SKILL.md`](../skills/go-app-kit-audit/SKILL.md) |
| **`outbox`** | Forbidden | Forbidden | Forbidden | Forbidden | [`skills/go-app-kit-outbox/SKILL.md`](../skills/go-app-kit-outbox/SKILL.md) |
| **`outbox/pgstore`** | Parent `outbox` only | Allowed | Forbidden | Forbidden | [`skills/go-app-kit-outbox/SKILL.md`](../skills/go-app-kit-outbox/SKILL.md) |

---

### Optional Adapter Submodules

Heavy drivers are isolated in nested Go modules instead of the root module: `mongo/` (`github.com/abeta-dev/go-app-kit/mongo`, `mongo-driver/v2`, zero `pgx/v5`) implements `scheduler.LeaseStore`/`LeaseRenewer`, `outbox.RelayStore`/`Enqueuer`/`Rescheduler` (plus `EnqueueCoalesceAppend`, `GetCoalescedItems`, `CancelPendingBy*` with single-pass serialized `bson.Raw` validation blocking `$where`/`$function`/`$accumulator`/`$expr`/`$jsonSchema`/`$regex`/BSON regex & JS types and `$comment`-nested payloads, and partial-indexed `OldestDuePendingAt`), `audit.Store` + `audit.TailLoader` (`LastTail` + clock-skew-safe `AppendWithRetry` scoped to `(tenant_id, prev_hash)` conflicts + reverse-chronological `ListFiltered` with UTC `From`/`To` bounds and ReDoS-safe `Query` search), `notifications.PushDeviceStore` (`PushDeviceStore` with atomic unique `(tenant_id, device_id)` ownership rebinding, owner-scoped `RevokeDevice`, `device_id`-ordered `ListActiveDevices`, DPDP/GDPR `DeleteUserDevices`, and `EnsureIndexes`/`EnsurePushDeviceIndexes`), `IsDuplicateKey`/`IsNotFound`, `Connect`/`Ping` (`WithTimeout`, `WithNilSliceAsEmpty`), `MetricsMonitor` (including `PoolClearedTotal`), single-use SHA-256 TTL `OAuthStateStore` (`oauthstate.StateStore` with unified `oauthstate` sentinels), atomic global/user `CacheEpochStore` (`cacheepoch.Store` with unified `cacheepoch.ErrEmptyUserID`), and the `go-libs` `revocation.Backend`/`SubjectRevocationStore`, `runtimesettings.Source` (`RuntimeSettingsStore`), `featureflag.Store`, and `idempotency.Store`, while `storage/s3/` (`github.com/abeta-dev/go-app-kit/storage/s3`, `minio-go/v7`) implements `storage.Store`, `storage.Copier`, `storage.OptionCopier` (`CopyOptions = storage.CopyOptions`), `storage.CrossBucketCopier`, `storage.DefaultCacheControlProvider`, `storage.OptionPresignGetter`, `storage.LengthPresignPutter`, `storage.OptionPresignPutter`, and `storage.PostPresigner` (`PresignedRequest`, `PresignPutOptions`, and `PresignedPost` aliased to `storage.*`, unified `ErrInvalidCacheControl = storage.ErrInvalidCacheControl`, `CopyObject` with sanitized `UserMetadata` header filtering and cross-store `Cache-Control` isolation) for AWS S3, Cloudflare R2, and MinIO alongside browser-safe SigV4 `PresignPutWithOptions`/`PresignPutWithLength`, opt-in 1-RPC `WithIdempotentDelete`, and dual-bucket `NewScopedStore` (defaulting unset `PrivateCacheControl` to `"private, no-store"`). Submodules depend on a **published** root release (never a `replace`), the root never depends on them, and `./scripts/check_submodules.sh` fails if the root `go.mod`/`go.sum` mention the driver. Inside `mongo/`, `AuditStore` depends strictly on a narrow unexported `appendReader` seam (insert/find only, compile-time append-only), while mutable stores depend on the `collection` seam embedding `appendReader`; inside `storage/s3/`, `Store` depends on the narrow `objectAPI` seam, keeping business logic unit-testable with fakes or `httptest` mocks and the driver surface isolated in a single file.

## 3. Core Interface Contracts

| Package | Primary Port Interface | Built-In Adapters | Security / Reliability Invariant |
| :--- | :--- | :--- | :--- |
| **`outbox`** (+ `outbox/pgstore`) | `RelayStore`, `Enqueuer`, `Rescheduler`, `Publisher` | `outbox/pgstore.Store`, `MemoryStore`, `Relay`, `PublisherFunc` | Core `outbox` is `pgx`-free; `outbox/pgstore` provides `SELECT ... FOR UPDATE SKIP LOCKED` + UUID `lease_token` fencing, `DeferUntil`/`Reschedule` without retry increment, `DedupeKey` pending coalescing (`ErrDedupeKeyDisabled` fail-closed when disabled). |
| **`audit`** (+ `audit/pgstore`) | `Store`, `ChainLocker`, `Recorder` | `audit/pgstore.Store`/`NewRecorder`, `MemoryStore`, `NewRecorder` | Core `audit` is `pgx`-free; tamper-evident length-prefixed SHA-256 v2 (`ComputeHashV2`/`VerifyChainV2`/`VerifyChainAcrossEpochsFrom`, authenticated `MetadataHashEpochKey`, canonical `UseNumber()` JSON parity), keyed HMAC-SHA256 v3 required by default (`ErrHashKeyRequired` without `WithHashKey` or an explicit `WithHashVersion`; `HashVersionV3`, `HashKey` with eager cloning, all-zero rejection, and `fmt`/`slog`/`json` redaction, `WithHashKey`, `ComputeHashV3`, `VerifyChainV3`, `VerifyChainAcrossEpochsWithKeys` failing closed on zero keys and omitting `ExpectedHash` on v3 mismatches to prevent an HMAC oracle), legacy v1 (`ComputeHash`/`VerifyChain`), monotonic UUIDv7 ordering, per-tenant cancelable locks, PostgreSQL `pg_advisory_xact_lock` multi-replica serialization, JSON diffing (`ComputeDiff`), append-only trigger DDL. |
| **`pdf`** | `Renderer` | `ChromiumRenderer` (default), `PureGoRenderer` | Ephemeral loopback HTTP server for Chromium (SSRF isolation, no `file://` access), pure-Go HTML/`RenderLines` with linear `O(N)` tag-boundary stripping, currency transliteration, `"Page N of M"` footers, and input/page DoS bounds (`ErrPureGoLimitExceeded`), bounded concurrency semaphore, `html/template` auto-escaping. |
| **`notifications`** (+ `notifications/pgstore`) | `Sender`, `PushDeviceStore`, `FCMTokenProvider` | `SMTPSender`, `BrevoSender`, `ResendSender`, `WebPushSender`, `FCMSender`, `APNSSender`, `PushDispatcher`, `MemoryPushDeviceStore`, `notifications/pgstore.Store`, `WhatsAppSender`, `SMSSender`, `SlackSender`, `WebhookSender` | Core `notifications` is `pgx`-free; bounded workerpool `SendAsync` (deep-cloned messages), priority fallback `SendWithFallback`, pure-stdlib RFC 8291/8292 Web Push (`aes128gcm` + ES256 VAPID + `ValidateWebPushSubscription` mathematical NIST P-256 curve validation), FCM HTTP v1, and direct APNs HTTP/2 (`.p8` ES256 JWT with 45m rotation) with `go-libs/urlguard` SSRF endpoint allowlisting, `ValidateClickPath` open-redirect defense, raster-only `SanitizePushAssetURL` icon/badge/image URL hygiene, 4 KiB bounded payloads, automatic dead-token revocation (`ErrDeviceUnregistered`), deterministic 4-level timezone & per-call `DispatchWithOptions` `QuietHours` deferral, atomic `PushDevice.ConsentVersion` rebinding across `MemoryPushDeviceStore` and PostgreSQL `notifications/pgstore`, Brevo `html.EscapeString` XSS defense, strict HTTP/HTTPS URL validation, non-redirecting default HTTP clients, secret-redacted bounded error snippets with 1 MiB drain caps, E.164 phone & strict WhatsApp template validation, constant-time HMAC-SHA256 `WebhookVerifier` with replay-window enforcement. |
| **`export`** | `Exporter[T]`, `Column[T]` | `CSVStreamer[T]`, `RenderCSVBytes[T]`, `StreamHTTP[T]`, `StreamHTTPCompressed[T]` | Constant-memory streaming, Excel UTF-8 BOM, hardened CWE-1236 formula-injection escaping (`=,+,-,@,\t,\r,\n,|,%` across ASCII/Unicode controls, Unicode spaces, all `unicode.Cf` format/BiDi/zero-width/BOM chars, strict decimal validation), BiDi/C1-safe `Content-Disposition` filenames, `SanitizeCSVRow`, RFC 9110 `Accept-Encoding` negotiation. |
| **`storage`** | `Store`, `Copier`, `OptionCopier`, `CrossBucketCopier`, `VerifiedSHA256Store`, `DefaultCacheControlProvider`, `OptionPresignGetter`, `LengthPresignPutter`, `OptionPresignPutter`, `PostPresigner` | `LocalStore`, `MemoryStore`, `ScopedStore` | Strict `ValidateKey` traversal blocking, printable US-ASCII `CacheControl` validation (`ErrInvalidCacheControl`), dual-scope `public/` vs. `private/` isolation (`ErrScopeViolation`, fail-closed `ErrNilStore` on nil/uninitialized `*ScopedStore`), scoped option-presign/POST forwarding (`ErrUnsupportedOperation`), optional zero-RAM same-store (`Copier`) & cross-bucket (`CrossBucketCopier`) promotion with `MaxObjectBytes()` checks, `VerifiedSHA256Store`-gated digest trust, and `4 MiB` + `0600` temp-file streaming SHA-256 fallback respecting `DefaultCacheControlProvider`, atomic `0600` + `fsync` + `os.Rename` writes, RFC 5987 `Content-Disposition` (`go-libs/httputil`), and constant-time HMAC-SHA256 presigning returning `ErrInvalidSignature` on invalid signatures. |
| **`scheduler`** | `LeaseStore`, `LeaseRenewer` | `FileLeaseStore`, `MemoryLeaseStore` | Cross-process OS `flock` + `0600` PID-file lease fencing (`FileLeaseStore`), multi-replica `WithJitter`, periodic background lease renewal (`LeaseRenewer` + `WithLeaseRenewInterval`), optional `WithReleaseOnComplete`, panic recovery barrier in `RunOnce`, graceful drain in `Start`. |
| **`expirywatch`** | Stateless (`Evaluate`, `EvaluateByCategory`, `UpcomingWithin`) | Standard-library pure evaluator | Zero external dependencies; classifies `Item` expirations into `StatusVerified`, `StatusExpiring`, `StatusExpired`, and `StatusPending` with optional per-item `WarnWindow` overrides (`EffectiveWarnWindow`), trimmed category grouping (`DefaultCategory`), windowed `UpcomingWithin` filtering, soonest-first `Alerts`, and `CompliancePct`. |
| **`consent`** | Stateless (`NewReceipt`, `Summarize`, `FoldLedger`, `IsPurposeAllowed`) | Standard-library consent ledger | Zero external dependencies; validates `Decision`, records keyed HMAC-SHA256 `HMACIP` digests (legacy `HashIP` deprecated since `v0.27.0`), computes audience `ResponseRatePct`, and folds append-only purpose-scoped `LedgerEntry` transitions with fail-closed empty-policy handling and notice staleness checks. |
| **`dataport`** | `JobStore`, `RowValidator[T]`, `CommitFunc[T]`, `RollbackFunc` | `Engine[T]`, `MemoryJobStore`, `NewLifecycleMachine` | Built atop `go-libs/csvimport` and `go-libs/fsm` (zero `pgx`/`gin`/`go-fintech-india`); enforces `dry_run -> committed -> rolled_back` FSM transitions, exception/empty-batch guards (`SkipInvalid`, `ErrHasRowExceptions`, `ErrNoValidRows`), per-job transition serialization, and deep-cloned `MemoryJobStore` records. |
| **`avscan`** | `Scanner` (`Scan`, `Ping`), `DialFunc` | `ClamAVScanner`, `NoopScanner`, `FuncScanner` | Zero external dependencies; TCP `zPING`/`zINSTREAM` chunked framing (`MinChunkSize..MaxChunkSize`), fail-closed default (`WithFailOpen(false)`), strict `WithMaxBytes` & `MaxResponseBytes` caps, immediate `context.AfterFunc` socket cancellation, and malware/oversize verdicts that never fail open. |
| **`linkpreview`** | `Fetcher` (`Fetch`) | `HTTPFetcher` (`NewFetcher`), `CachedFetcher` (`NewCachedFetcher`) | Built atop `go-libs/urlguard` + Go stdlib only; SSRF validation via `urlguard.Validate` + `SafeDialFunc` (`WithDialFunc`) + `SafeCheckRedirect` + single-label hostname blocking, `WithSkipHosts`/`WithHostPolicy` domain-only fallbacks, bounded LRU positive/negative TTL caching with singleflight coalescing, redirect credential stripping, bounded `</head>` scanning (`MaxBodyBytes`), `SanitizePreview`, `ExtractFirstURL`, and extracted URL re-validation (`http`/`https` only). |
| **`lgtmclient`** | Concrete `Client` (`New`, `ProbeStack`, `QueryPrometheusInstant`, `QueryLokiLogs`, `ActiveAlerts`, `ReadHostStats`) | Hardened HTTP client (`urlguard.SafeDialContext`, redirect blocking) + `os.OpenRoot` procfs reader | Built atop `go-libs/urlguard` + Go stdlib only; SSRF-safe by default with explicit `WithAllowPrivateNetworks(true)` opt-in for internal clusters, bounded response caps (`DefaultMaxResponseBytes = 2 MiB`), redacted errors, singleflight-cached concurrent `ProbeStack`, and portable `NodeExporter` + injectable `WithProcRoot` fallback host metrics. |
| **`upload`** | `Store`, `ObjectStore`, `PostPresigner`, `ObjectStatter`, `CacheControlPresigner`, `CacheControlObjectStore`, `AVScanner`, `LegalHoldChecker` | `Pipeline`, `ScanWorker`, `GCWorker`, `MemoryStore`, `AVScannerFunc`, `LegalHoldCheckerFunc` | Built atop `go-libs/fileguard` + Go stdlib only; non-overlapping non-public staging/final/quarantine prefixes, `QuarantineCacheControl` (`"private, no-store"`), R2-safe POST/PUT presign fallback, MIME-vs-extension & percent-traversal blocking, pre-read `ObjectStatter` + bounded `fileguard` verification, fail-closed owner/tenant binding on `Complete`, constant-time SHA-256 verification across promotion and tail-drained `ScanWorker` scans, CAS-race-safe and panic-safe uncommitted object cleanup, and fail-closed legal-hold `GCWorker` (`RunOnce`/`Delete`). |
| **`privacy`** | `SectionCollector`, `LegalHoldChecker`, `ErasureStep` | `Exporter`, `SectionFunc`, `ErasureOrchestrator`, `LegalHoldCheckFunc`, `StepFunc` | Pure Go standard library; immutable registration-time section/step name capture, streaming `MaxBytes`-bounded section encoding (`ErrExportTooLarge`) with opt-in `WithBudgetTruncation`/`BudgetTruncator` setting `ExportManifest.Truncated`, opt-in copy-on-write pre-audit `WithValueRedactor`/`RedactSecretStringValues`/`RedactedPlaceholder` scrubbing embedded API keys and PEM blocks from string values while leaving object keys untouched, streaming JSON token secret-leak auditing (delimited keys, expanded credential set, PEM private-key detection, `ErrSecretLeakDetected` without echoing values), deterministic JSON (with embedded digests) and non-executable `0644` ZipSlip-guarded ZIP archives, optional fail-closed tenant (`WithRequireTenant`/`WithErasureRequireTenant`) and legal-hold wiring (`WithRequireLegalHoldChecker`), per-subject context-cancelable erasure locking, fail-closed `LegalHoldChecker` evaluation (`ErrLegalHoldActive`), and ordered idempotent `ModePseudonymize`/`ModeHardDelete` pipelines with persisted `StepStatus`/`FailedStep`/`PendingSteps` retry recovery and post-erasure hooks. |

---

## 4. Schema & DDL Governance

PostgreSQL DDL migrations are versioned alongside their owning packages and verified by `./scripts/check_version.sh`:
- `audit/ddl/001_audit_logs.sql` — Range-partitioned append-only audit table with immutability trigger.
- `notifications/ddl/001_push_devices.sql` — Multi-tenant push device registry with `UNIQUE (tenant_id, device_id)` atomic ownership rebinding, `consent_version`, active-device partial index in `device_id` order, and RLS-ready policy template.
- `outbox/ddl/001_outbox_events.sql` — Outbox events state table (`pending`, `processing`, `published`, `dead_letter`).
- `outbox/ddl/002_outbox_concurrency_index.sql` — Partial covering index optimizing `SKIP LOCKED` batch polling.
- `outbox/ddl/003_outbox_dedupe_key.sql` — Optional additive `dedupe_key` column and partial unique index enabling pending-event coalescing.
- `outbox/ddl/004_outbox_published_prune_index.sql` — Partial index on `published_at` for `PUBLISHED` rows, serving `pgstore.PrunePublished` retention batches.
- Detailed state-machine rationale: [`docs/adr/0001-outbox-leasing-state-machine.md`](adr/0001-outbox-leasing-state-machine.md).
