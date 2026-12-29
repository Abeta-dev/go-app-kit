# go-app-kit

> Current main-line published release: `v0.28.0`. The lightweight `v0.3.0` tag points to an earlier commit and remains an immutable, separate artifact. See [Release Baseline](docs/RELEASE_BASELINE.md) before selecting a release or publishing a reconciliation.

[![CI](https://github.com/abeta-dev/go-app-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/abeta-dev/go-app-kit/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/abeta-dev/go-app-kit.svg)](https://pkg.go.dev/github.com/abeta-dev/go-app-kit)
[![Coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/abeta-dev/go-app-kit/main/.github/badges/coverage.json)](https://github.com/abeta-dev/go-app-kit)
[![Docs Portal](https://img.shields.io/badge/docs-abeta--dev.github.io%2Fgo--app--kit-00ADD8?logo=read-the-docs&logoColor=white)](https://abeta-dev.github.io/go-app-kit/)
[![llms.txt](https://img.shields.io/badge/llms.txt-AI--Ready-7C3AED)](https://abeta-dev.github.io/go-app-kit/llms.txt)
[![Code Quality: golangci-lint](https://img.shields.io/badge/code%20quality-golangci--lint-brightgreen?logo=go)](https://golangci-lint.run/)
[![Go Version](https://img.shields.io/badge/Go-1.26.0-00ADD8?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/abeta-dev/go-app-kit/badge)](https://scorecard.dev/viewer/?uri=github.com/abeta-dev/go-app-kit)
[![Vulnerabilities](https://img.shields.io/badge/govulncheck-0%20vulns-brightgreen)](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)

**Production-grade enterprise application and domain accelerator kit for Go.**

While [`go-libs`](https://github.com/abeta-dev/go-libs) provides low-level, zero-dependency microservice systems engineering (resilience, concurrency pools, rate limiting, SRE golden signals), **`go-app-kit`** delivers 15 core enterprise application infrastructure packages: **transactional outbox with PostgreSQL DDL, PDF document generation with GST invoice templates, multi-channel notifications (SMTP, WhatsApp, SMS, Slack, Webhooks, 24h cascade router), partitioned compliance audit logging, streaming data exports, zero-leak object storage with HMAC-SHA256 presigned URLs, distributed & local OS flock lease-fenced periodic job scheduling, document/license expiry compliance evaluation, DPDP/GDPR digital consent receipts, staged CSV data migration with FSM-enforced commit/rollback lifecycles, zero-dependency pluggable ClamAV malware scanning, SSRF-hardened OpenGraph/HTML link metadata previews, SSRF-hardened LGTM stack health probing, PromQL/LogQL/Alertmanager queries & host metrics, staged secure upload pipelines with `go-libs/fileguard` verification, antivirus scanning, and legal-hold-aware GC, and zero-dependency data-subject export (GDPR portability, DPDP access) & legal-hold-aware idempotent erasure** (composing seamlessly with statutory companion [`go-fintech-india`](https://github.com/abeta-dev/go-fintech-india)).

---

## Architecture & Ecosystem Role

```
┌────────────────────────────────────────────────────────────────────────────────┐
│                           Enterprise Microservices                             │
│                     (Invoicing, Orders, Fintech, B2B SaaS)                     │
└─────────────────────────┬────────────────────────────┬─────────────────────────┘
                          │ imports                    │ imports
                          ▼                            ▼
┌─────────────────────────────────────────┐  ┌───────────────────────────────────┐
│      github.com/abeta-dev/go-app-kit    │  │ github.com/abeta-dev/             │
│                                         │  │   go-fintech-india (Companion)    │
│   ├── outbox/        PostgreSQL Outbox  │  │                                   │
│   ├── pdf/           HTML-to-PDF / GST  │  │   ├── GSTIN (mod-36), PAN, IFSC   │
│   ├── notifications/ Multi-channel      │  │   ├── Aadhaar (Verhoeff D5)       │
│   ├── audit/         Compliance Trails  │  │   ├── Money (exact paise math)    │
│   ├── export/        Streaming CSV/BOM  │  │   └── FY & AP/AR Aging            │
│   ├── storage/       Object & Presign   │  │                                   │
│   ├── scheduler/     Lease-Fenced Jobs  │  │                                   │
│   ├── expirywatch/   Expiry Evaluator   │  │                                   │
│   ├── consent/       Consent Ledger     │  │                                   │
│   ├── dataport/      CSV Migration FSM  │  │                                   │
│   ├── avscan/        ClamAV Malware     │  │                                   │
│   ├── linkpreview/   SSRF Link Previews │  │                                   │
│   ├── lgtmclient/    LGTM Stack Client  │  │                                   │
│   ├── upload/        Staged Uploads/GC  │  │                                   │
│   └── privacy/       DPDP/GDPR Privacy  │  │                                   │
└────────────────────┬────────────────────┘  └───────────────────────────────────┘
                     │ builds upon
                     ▼
┌────────────────────────────────────────────────────────────────────────────────┐
│                         github.com/abeta-dev/go-libs                           │
│                                                                                │
│   ├── workerpool/      Bounded panic-safe concurrent workers                   │
│   ├── circuitbreaker/  Microsecond circuit breaking (Three-state machine)      │
│   ├── ratelimit/       Token Bucket, Leaky Bucket, Sliding Window Counter      │
│   ├── retry/           Jittered exponential backoff                            │
│   └── logger/          Structured context-aware SRE logging                    │
└────────────────────────────────────────────────────────────────────────────────┘
```

---

## Installation & Workspace Configuration

### Standalone Import
When consuming `go-app-kit` in your microservice:
```bash
go get github.com/abeta-dev/go-app-kit@v0.28.0
```

### Multi-Module Local Development (`go.work`)
When working across both `go-app-kit` and `go-libs` simultaneously in a monorepo or local directory, use Go workspaces (`go.work`) to cleanly resolve dependencies without hardcoding machine-specific relative paths:

```bash
# Initialize a Go workspace at the root directory containing both repositories
go work init ./go-app-kit ./go-libs
```

With `go.work` in place, any changes in `go-libs` are immediately reflected in `go-app-kit` during compilation, testing, and debugging.

### Standard Distribution & Versioning Contract
`go-app-kit` contains no local `replace` directives. Published builds resolve `github.com/abeta-dev/go-libs` and `github.com/abeta-dev/go-fintech-india` from the Go proxy. The repository's immutable release and isolated-consumer verification are documented in [Release Baseline](docs/RELEASE_BASELINE.md), and the 15-Package Leaf-Import Isolation Matrix and strict **`N + 2` Minor-Release Deprecation Window Policy** are documented in [Versioning Policy](docs/VERSIONING.md).

### Concurrency Architecture & Dependency on `go-libs/workerpool`
`go-app-kit`'s asynchronous background execution in `notifications` (async multi-channel fan-out) and `audit` (asynchronous audit log ingestion) imports [`go-libs/workerpool`](https://github.com/abeta-dev/go-libs/tree/main/workerpool) directly. It leverages bounded concurrency, graceful draining, panic resilience, and Prometheus saturation metrics without maintaining any duplicated forks.

---

## Package Modules

### 1. `outbox` - PostgreSQL Transactional Outbox Engine
Guarantees at-least-once message delivery without dual-write race conditions:

> [!IMPORTANT]
> **Driver-Agnostic Adapter & PostgreSQL Subpackage**: Core `outbox` is completely `pgx`-free and defines driver-agnostic `RelayStore`, `Enqueuer`, and optional `Rescheduler` interfaces plus `NewMemoryStore()` (with `DedupeKey` coalescing and `DeferUntil` support). Production PostgreSQL deployments import `github.com/abeta-dev/go-app-kit/outbox/pgstore` (`pgstore.NewStore`, implementing `SELECT FOR UPDATE SKIP LOCKED`, UUID `lease_token` fencing, `Reschedule`, and optional `DedupeKey` upsert coalescing via `ddl/003_outbox_dedupe_key.sql`). Legacy `outbox.NewPGStore` / `DBOperator` / `Store` / `RelayConfig.Store` were removed in `v0.18.0`.

- **DDL** (`001_outbox_events.sql` & `002_outbox_concurrency_index.sql`): Production PostgreSQL schema with composite index `idx_outbox_poll ON outbox_events (status, next_retry_at, created_at)` for high-throughput, contention-free polling, `lease_token UUID` fencing, and `idx_outbox_aggregate ON outbox_events (aggregate_type, aggregate_id, created_at DESC)` for entity history lookups.
- **PostgreSQL Adapter (`outbox/pgstore`)**: Core `outbox` is driver-agnostic and `pgx`-free; `outbox/pgstore` operates exclusively with PostgreSQL via `github.com/jackc/pgx/v5` parameterized queries (`$1, $2, ...`) and fails closed with `ErrDedupeKeyDisabled` if `DedupeKey` is supplied without `WithDedupeKeySupport(true)`.
- **Relay Poller** (`NewRelay`): Queries ready events using `SELECT ... FOR UPDATE SKIP LOCKED` and atomic lease renewal (`WithLeaseDuration`) with fencing tokens to allow multiple service replicas to poll concurrently without duplicate dispatches or lease clobbering.
- **Dead-Lettering & Backoff**: Full-jitter exponential backoff and configurable max retries transitioning unresolvable poison pills or exhausted retries to `DEAD_LETTER`.

```go
import (
    "github.com/abeta-dev/go-app-kit/outbox"
    outboxpg "github.com/abeta-dev/go-app-kit/outbox/pgstore"
)

outboxStore, _ := outboxpg.NewStore(pool)

// Transactionally write domain event inside database transaction
evt, _ := outbox.NewEvent("Invoice", "INV-100", "InvoiceIssued", invoicePayload)
err := outboxStore.Insert(ctx, tx, *evt)

// Autonomous background relay
relay, _ := outbox.NewRelay(outbox.RelayConfig{
    RelayStore:   outboxStore,
    Publisher:    kafkaPublisher,
    PollInterval: 1 * time.Second,
})
go relay.Start(ctx)
```

---

### 2. `pdf` - HTML-to-PDF Document Generator
Pluggable HTML-to-PDF compilation supporting **modern headless Chromium (`NewChromiumRenderer`, the sandboxed default when no `WithRenderer` is given)** and **zero-dependency pure-Go PDF 1.4 (`NewPureGoRenderer`)** with responsive page options and embedded production templates (the archived `wkhtmltopdf` backend and its dependency were removed after `v0.28.0`):
- **Modern Backends**:
  - `NewChromiumRenderer`: Drives headless Chrome/Chromium (`--headless=new --print-to-pdf=...`) with ephemeral loopback HTTP serving when `EnableLocalFileAccess` is `false` (blocking `file://` SSRF), CSS `@page` margin/orientation injection, and bounded concurrency.
  - `NewPureGoRenderer`: Zero external binaries, zero CGO, pure-Go PDF 1.4 compiler for HTML blocks or plain-text lines (`RenderLines`), linear `O(N)` tag-boundary HTML stripping, currency/punctuation transliteration (`₹` → `INR `, `€` → `EUR `, `£` → `GBP `), optional `"Page N of M"` footers (`WithPureGoPageNumbers`), input/page DoS bounds (`ErrPureGoLimitExceeded`), and multi-page pagination in scratch containers or desktop `.dmg` binaries.
- **Options**: Margins (mm), PageSize (`A4`, `Letter`, `Legal`), Orientation (`Portrait`, `Landscape`), and Title metadata. `WithDPI` is kept for custom renderers; neither built-in renderer uses it.
- **Embedded Templates**:
  - `pdf.GSTInvoiceTemplate`: Indian GST-compliant B2B Tax Invoice with Supplier/Buyer GSTINs, HSN/SAC codes, CGST/SGST/IGST breakdown, Bank NEFT/RTGS details, and Authorized Signatory block.
  - `pdf.ReceiptTemplate`: Clean, modern payment receipt for SaaS and transaction settlements.

```go
import "github.com/abeta-dev/go-app-kit/pdf"

// 1. Headless Chromium backend (full CSS/Flexbox, loopback SSRF isolation)
chromium := pdf.NewChromiumRenderer(pdf.WithChromiumMaxConcurrency(4))
pdfBuf, err := pdf.GenerateFromTemplate(pdf.GSTInvoiceTemplate, invoiceData,
    pdf.WithRenderer(chromium),
    pdf.WithPageSize("A4"),
    pdf.WithOrientation("Portrait"),
    pdf.WithMargins(10, 10, 10, 10),
)

// 2. Zero-dependency pure-Go PDF 1.4 backend (no host browser binary required)
pureGoBuf, err := pdf.GenerateFromTemplate(pdf.ReceiptTemplate, receiptData,
    pdf.WithRenderer(pdf.NewPureGoRenderer()),
    pdf.WithTitle("Payment Receipt"),
)
```

---

### 3. `notifications` - Multi-Channel Notification Dispatcher
Central broker powered by bounded workerpools (adhering to the [`go-libs/workerpool`](https://github.com/abeta-dev/go-libs/tree/main/workerpool) concurrency architecture) supporting sync and async delivery:
- **SMTP Email** (`NewEmailSender`), **Brevo Transactional Email** (`NewBrevoSender`), & **Resend HTTP Email** (`NewResendSender`): RFC 2822 / MIME multipart messaging (text/plain, text/html, attachments, and authentication), Brevo v3 REST API with `html.EscapeString` XSS defense and 1 MiB response caps, and pure-stdlib Resend POST `/emails` API with `Idempotency-Key`, `reply_to`, HTML body, `ResendTag` tags, `SendWithResult` / `OnSent` provider message ID capture, and structured PII-free `*ProviderError` responses.
- **Recipient-Timezone Quiet-Hours Deferrer** (`NewQuietHours`, `QuietHours.IsQuiet`, `QuietHours.IsQuietIn`, `QuietHours.NextAllowedTime`, `QuietHours.NextAllowedTimeIn`): Defers non-urgent notifications across daytime, overnight wrap-around, and DST transitions using IANA names or cached `*time.Location` instances with clean fallback to `DefaultTimezone` and `time.UTC`.
- **WhatsApp** (`NewWhatsAppSender`): Meta WhatsApp Cloud API v20+ with Bearer authorization, text and template dispatch (`template_name`, `template_lang`, `template_params_json`), 1 MiB response caps, and simulated testing mode.
- **SMS** (`NewSMSSender`): Indian DLT-compliant transactional SMS gateway with Principal Entity ID (`pe_id`), DLT Template ID (`template_id` via `SMSConfig.TemplateID` or `Message.Metadata["template_id"]`), 1 MiB response caps, and approved sender headers.
- **Slack** (`NewSlackSender`): SSRF-guarded (`go-libs/urlguard` + `SafeDialContext`, configurable via `SlackConfig.URLGuardOptions`) structured Slack Webhook adapter with priority color bars (Red for Critical, Orange for High, Blue for Normal, Green for Low) and metadata fields.
- **Webhook & Standard Webhooks / Svix** (`NewWebhookSender`, `VerifyWebhook`, `WebhookVerifier`, `NewStandardWebhookVerifier`, `VerifyStandardWebhook`, `SignStandardWebhook`): SSRF-guarded (`go-libs/urlguard` + `SafeDialContext`, configurable via `WebhookConfig.URLGuardOptions`) HTTP POST webhook with `X-Signature-SHA256` HMAC tamper-proofing plus full Standard Webhooks / Svix verification (`whsec_<base64>` secrets, `webhook-*` & `svix-*` headers, space-delimited `v1,<base64>` key-rotation signatures, constant-time HMAC-SHA256, and configurable replay-window tolerance).
- **Web Push, FCM & APNs Multi-Platform Push Engine** (`NewWebPushSender`, `ValidateWebPushSubscription`, `ValidatePushDevice`, `SanitizePushAssetURL`, `EncryptWebPushPayload`, `SignVAPIDHeader`, `GenerateVAPIDKeys`, `NewFCMSender`, `NewServiceAccountTokenProvider`, `NewAPNSSender`, `NewMemoryPushDeviceStore`, `notifications/pgstore.NewStore`, `NewPushDispatcher`, `WithPushRecipientTimezone`, `DispatchWithOptions`, `WithDispatchTimezone`, `WithDispatchQuietHours`, `PushDevice.ConsentVersion`, `EvaluateCascadeWithPush`): Pure Go 1.26 stdlib RFC 8291 (`aes128gcm`) & RFC 8292 (ES256 VAPID) Web Push with mathematical NIST P-256 curve validation (`ecdh.P256().NewPublicKey`), FCM HTTP v1 (Android channels, APNs, webpush `fcm_options.link` + sanitized `webpush.notification`, context-cancelable OAuth refresh), and direct APNs HTTP/2 `.p8`, paired with `go-libs/urlguard` HTTPS port 443 SSRF endpoint allowlisting, open-redirect `ValidateClickPath` enforcement, raster-only `SanitizePushAssetURL` icon/badge/image URL hygiene, 4 KiB `MarshalBounded` payloads (incl. `BadgeURL` & `Data`), deterministic 4-level recipient timezone & per-call quiet-hours deferral, atomic `ConsentVersion` shared-device rebinding, PostgreSQL `notifications/pgstore` + `notifications/ddl/001_push_devices.sql` (keeping core `notifications` `pgx`-free), and automatic HTTP `404`/`410`/APNs/FCM `UNREGISTERED` dead-token pruning.
- **Fallback Chain & 24-Hour Cascade Router** (`SendWithFallback`, `EvaluateCascade`, `EvaluateCascadeWithPush`, `ServiceWindow`, `CascadePolicy`, `CascadeDecision`): Priority fallback delivery across channels and cost-optimal routing across zero-cost push/session/in-app/email or urgent paid channels (`ChannelPush`, `ChannelWhatsAppSession`, `ChannelWhatsAppTemplate`, `ChannelDLTSMS`).

```go
import "github.com/abeta-dev/go-app-kit/notifications"

broker := notifications.NewBroker(notifications.DefaultConfig())
broker.RegisterSender(notifications.NewEmailSender(emailConfig))
broker.RegisterSender(notifications.NewSlackSender(slackConfig))

// Non-blocking async dispatch via workerpool
err := broker.SendAsync(ctx, notifications.Message{
    Title:      "Invoice INV-2026 Ready",
    Body:       "Your invoice is attached.",
    Priority:   notifications.PriorityHigh,
    Recipients: []string{"billing@client.com"},
    Channels:   []notifications.Channel{notifications.ChannelEmail},
    Attachments: []notifications.Attachment{
        {Filename: "INV-2026.pdf", ContentType: "application/pdf", Data: pdfBytes},
    },
})
```

---

### 4. `audit` - Audit Trail & State Diffing
Structured audit logging with relational persistence, cryptographic hash-chaining, and change tracking:
- **DDL** (`001_audit_logs.sql`): Partitioned by range on `created_at` with trigger-enforced append-only constraints (`trg_prevent_audit_log_modification`).
- **Tamper-Evident Hash Chaining & Cross-Epoch Verification** (`ComputeHash`, `ComputeHashV2`, `ComputeHashForVersion`, `ResolveEventHashes`, `ResolveHashVersion`, `VerifyChain`, `VerifyChainV2`, `VerifyChainAcrossEpochs`, `VerifyChainAcrossEpochsFrom`, `ChainVerification`, `ChainLocker`, `Event.PrevHash`, `Event.Hash`): Core `audit` is completely `pgx`-free and computes length-prefixed canonical SHA-256 v2 chains covering the full event envelope (`TenantID`, `Actor`, `BeforeState`, `AfterState`, `Diff`, `Metadata` including authenticated `MetadataHashEpochKey`, `PrevHash`) with `UseNumber()` JSON round-trip parity and monotonic UUIDv7 ordering via driver-agnostic `audit.Store` + `audit.NewRecorder` (`audit.NewMemoryStore` or `github.com/abeta-dev/go-app-kit/audit/pgstore.NewRecorder` with automatic multi-replica `pg_advisory_xact_lock`; legacy `audit.NewPGRecorder` / `DBOperator` removed in `v0.18.0`), verifies migrated `v1 -> v2` chains across pages (`VerifyChainAcrossEpochsFrom`) while forbidding downgrades (`ErrHashVersionDowngrade`), requires a keyed `HashVersionV3` by default (HMAC-SHA256 via `WithHashKey`; `NewRecorder` fails with `ErrHashKeyRequired` unless a key or an explicit `WithHashVersion(HashVersionV2)` is passed; verified with `VerifyChainV3` / `VerifyChainAcrossEpochsWithKeys`) so a database writer without the key cannot recompute the chain, loads cold tail hashes, and advances tail state strictly after persistence succeeds.
- **State Diffing** (`ComputeDiff`): Computes field-level property changes (`Old` vs `New`) between before and after JSON states.
- **Context Extraction**: Pulls `Actor`, IP address, and comments from context without contaminating domain signatures.

```go
import "github.com/abeta-dev/go-app-kit/audit"

// Computes field-level differences and records asynchronously
event := audit.NewEvent(ctx, "INVOICE_UPDATE", "Invoice", "INV-100", beforeState, afterState)
_ = recorder.RecordAsync(event)

// Verify chronological audit rows across epochs or pages (direct struct fields or rehydrated metadata JSONB).
// Recorders need audit.WithHashKey (keyed v3); pass every key still in use after a rotation.
result := audit.VerifyChainAcrossEpochsWithKeys(events, prevPageLastHash, prevPageFinalVersion, hashKey)
if !result.Valid {
    log.Printf("tamper detected at index %d (event %s): %v", result.FailedIndex, result.FailedEventID, result.Err)
}
```

---

### 5. `export` - Streaming Data Exporter
High-throughput, low-memory CSV streaming:
- Stream directly to `io.Writer` or `http.ResponseWriter` without buffering complete datasets in memory.
- Prepend UTF-8 BOM (`\xEF\xBB\xBF`) for seamless Microsoft Excel rendering.
- Configurable delimiters (`,`, `;`, `\t`), CRLF endings, and row batch flushing.
- **`SanitizeCSVCell` / `SanitizeCSVRow` / `RenderCSVBytes[T any]`**: Hardened CWE-1236 formula-injection protection stripping leading ASCII/Unicode control chars, Unicode spaces, and all Unicode format (`unicode.Cf`) chars (zero-width, soft hyphen, BiDi marks, BOM) before checking formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, `|`, `%`), rejecting non-decimal `ParseFloat` literals (`+Inf`, `-Inf`, `+NaN`, `+1_000`, `+0x1p2`), plus row-level sanitization and in-memory CSV byte rendering.
- **`StreamHTTP[T any]`**: Helper function to stream CSV directly to HTTP response writers (including Gin `c.Writer`), writing headers (`Content-Type`, sanitized `Content-Disposition` stripping `;`, quotes, path separators, whitespace-padded traversal basenames, ASCII/C1 control chars, and Unicode format/BiDi overrides, `X-Content-Type-Options: nosniff`, `Cache-Control`) automatically with BOM and CRLF.
- **`StreamHTTPCompressed[T any]` & `NegotiateEncoding`**: RFC 9110 `Accept-Encoding` content negotiation (`br` and `gzip` with `q=` weights, preferring Brotli on ties) using `sync.Pool`-recycled Brotli and Gzip streaming writers and automatic `Vary: Accept-Encoding` headers.

```go
import (
    fintech "github.com/abeta-dev/go-fintech-india"
    "github.com/abeta-dev/go-app-kit/export"
)

columns := []export.Column[InvoiceRow]{
    {Header: "Invoice ID", Extractor: func(i InvoiceRow) string { return i.ID }},
    {Header: "Amount (INR)", Extractor: func(i InvoiceRow) string { return fintech.FormatINRPaise(i.AmountPaise) }},
    {Header: "GSTIN", Extractor: func(i InvoiceRow) string { return i.BuyerGSTIN }},
}

// 1. HTTP streaming directly to client / browser (uncompressed or Accept-Encoding br/gzip compressed)
err := export.StreamHTTP(w, "invoices.csv", columns, invoiceList)
err = export.StreamHTTPCompressed(w, r, "invoices.csv", columns, invoiceList)

// 2. Low-level chunked CSV streamer
streamer := export.NewCSVStreamer(responseWriter, columns, export.WithBOM(true))
for rows.Next() {
    streamer.WriteRow(fetchNextRow())
}
streamer.Flush()
```

---

### 6. `storage` - Zero-Leak Object Storage & Presigned URL Engine
Content-addressed artifact archiving (both in-memory via `NewMemoryStore` and durable local atomic filesystem via `NewLocalStore`) and time-bounded HMAC-SHA256 presigned URLs for generated `pdf` invoices and `export` CSV reports:
- **Local Atomic Filesystem Store (`NewLocalStore`)**: Streams payloads into sibling temporary files with strict owner-only permissions (`0600` files, `0700` directories by default), calls `fsync`, and atomically renames both the object payload and JSON metadata sidecar into place with zero partial writes on failure.
- **Path-Traversal Guard (`ValidateKey`)**: Rejects empty keys, leading/trailing slashes, empty segments (`//`), `.` or `..` traversal segments, Windows backslashes, and null bytes (`ErrInvalidKey`).
- **Bounded Stream Reading (`WithMaxObjectBytes` / `WithLocalMaxObjectBytes`)**: Enforces upload size limits via `io.LimitReader` (`ErrObjectTooLarge`), computes SHA-256 content digests (`ObjectMeta.SHA256Hex`), and defensively clones metadata maps.
- **Dual-Scope Public/Private Isolation, Optional Zero-RAM `Copier`/`CrossBucketCopier`, `CacheControl` & Staged Promotion (`NewScopedStore`, `Copier`, `OptionCopier`, `CrossBucketCopier`, `CopyOptions`, `ScopedStore.PublicURL`, `ScopedStore.Promote`)**: Enforces strict prefix routing (`public/` vs. `private/`, rejecting unscoped or private public-URL requests with `ErrScopeViolation`), validates and preserves `CacheControl` (`ErrInvalidCacheControl`), and safely promotes staged uploads after constant-time SHA-256 verification (`ErrChecksumMismatch`) and `MaxObjectBytes()` checks, automatically using zero-RAM server-side `Copier.Copy` (same store) or `CrossBucketCopier.CopyFromStore` (cross-bucket S3/R2 adapters) with bounded streaming fallback.
- **Deterministic & Attachment-Safe Presigned URLs (`PresignGet`, `PresignPut`, `PresignGetWithOptions`, `VerifyPresignedURL`, `ErrInvalidSignature`)**: Generates and verifies constant-time HMAC-SHA256 signed download and upload URLs bound to HTTP method, object key, content type, expiration timestamp, and sanitized `Content-Disposition` / `response-content-type` overrides, returning `ErrInvalidSignature` on tampered signatures or malformed signed queries.

```go
import "github.com/abeta-dev/go-app-kit/storage"

// Local atomic filesystem store (0600 files, temp write + fsync + atomic rename)
store, _ := storage.NewLocalStore("/var/lib/abeta/artifacts",
    storage.WithLocalBaseURL("https://objects.enterprise.internal"),
    storage.WithLocalSigningSecret([]byte("32-byte-hmac-signing-secret-key")),
    storage.WithLocalMaxObjectBytes(16*1024*1024),
)

meta, _ := store.Put(ctx, storage.PutInput{
    Key:         "invoices/2026/INV-2026-001.pdf",
    ContentType: "application/pdf",
    Body:        bytes.NewReader(pdfBytes),
    Metadata:    map[string]string{"gstin": "27AAPFU0939F1ZV"},
})
presigned, _ := store.PresignGet(ctx, meta.Key, 15*time.Minute)
```

---

### 7. `scheduler` - Distributed & Local Lease-Fenced Periodic Job Scheduler
Singleton periodic background job runner with distributed and local OS `flock`/PID-file lease fencing, panic recovery, and graceful in-flight draining:
- **Local OS `flock` + PID-File Mutual Exclusion (`NewFileLeaseStore`)**: Combines non-blocking OS advisory file locks (`flock`) with `0600` JSON PID/TTL lease metadata files for crash-safe cross-process mutual exclusion on a single machine (e.g., macOS LaunchAgent + desktop GUI app or CLI daemon).
- **Distributed Mutual Exclusion, Multi-Replica Jitter & Lease Renewal (`LeaseStore`, `LeaseRenewer`, `WithJitter`, `WithLeaseRenewInterval`, `WithReleaseOnComplete`, `NewMemoryLeaseStore`)**: Acquires a time-bounded job lease (`TryAcquire`) before each tick, staggers replicas with configurable random jitter to prevent thundering herds, renews active leases periodically in the background during long-running jobs via optional `LeaseRenewer` (canceling the job context if a lease is lost), and optionally releases leases immediately upon completion.
- **Panic Recovery Barrier (`RunOnce`)**: Converts job panics into structured errors forwarded to `WithErrorHandler` without crashing sibling background workers.
- **Graceful Shutdown (`Start`)**: Stops all tickers on `ctx.Done()` and waits for every in-flight job execution to complete before returning.

```go
import "github.com/abeta-dev/go-app-kit/scheduler"

// Local OS flock + PID file lease store for cross-process single-machine exclusion
leaseStore, _ := scheduler.NewFileLeaseStore("/var/run/abeta/locks")
defer leaseStore.Close()
sched, _ := scheduler.NewScheduler(leaseStore, "desktop-launchagent")

_ = sched.Register(scheduler.JobConfig{
    Name:       "gst-aging-snapshot",
    Interval:   1 * time.Hour,
    LeaseTTL:   55 * time.Minute,
    RunOnStart: true,
    Fn: func(ctx context.Context) error {
        return computeAgingSnapshot(ctx)
    },
})
go sched.Start(ctx)
```

---

### 8. `expirywatch` - Document & License Expiry Evaluator
Zero-dependency evaluator classifying documents, certificates, and licenses against default or per-item warning windows:
- **Statuses (`Status`)**: `StatusVerified`, `StatusExpiring`, `StatusExpired`, and `StatusPending` (when `ExpiresAt` is `nil` or zero).
- **Per-Item Warn Windows (`Item.WarnWindow`, `EvaluatedItem.EffectiveWarnWindow`)**: When `Item.WarnWindow > 0`, `Evaluate` overrides the call-level default `warnWindow` for that item and records the applied duration on `EvaluatedItem.EffectiveWarnWindow` (non-positive values fall back seamlessly to the call-level default).
- **Prioritized Alerts, Category Grouping & Window Filtering (`Evaluate`, `EvaluateByCategory`, `UpcomingWithin`, `DefaultCategory`)**: Computes `DaysLeft`, sorts `Alerts` soonest-first by expiration timestamp, calculates `CompliancePct` (`0..100`), groups reports by trimmed `Item.Category` (defaulting blank categories to `DefaultCategory` `"uncategorized"`), and extracts defensive sorted slices of `StatusExpiring` items due within a target duration via `UpcomingWithin`.

```go
import "github.com/abeta-dev/go-app-kit/expirywatch"

now := time.Now().UTC()
report := expirywatch.Evaluate(items, now, 30*24*time.Hour)
dueSoon := expirywatch.UpcomingWithin(report, 7*24*time.Hour)
byCategory := expirywatch.EvaluateByCategory(items, now, 30*24*time.Hour)
```

---

### 9. `consent` - Broadcast Acknowledgement & Digital Consent Ledger
Privacy-preserving acknowledgement receipts, keyed HMAC-SHA256 IP hashing, audience response summaries, and append-only purpose-scoped consent ledger folding:
- **Decisions (`Decision`)**: `DecisionAcknowledged`, `DecisionConsented`, `DecisionDeclined`, validated via `ValidateDecision`.
- **Receipts & Summaries (`NewReceipt`, `HMACIP`, `Summarize`)**: Captures `Receipt` records with keyed HMAC-SHA256 `IPHash` digests (`HashIP` is deprecated) and aggregates `AcknowledgedCount`, `ConsentedCount`, `DeclinedCount`, and `ResponseRatePct`.
- **Append-Only Ledger Folding (`FoldLedger`, `IsPurposeAllowed`, `IsPurposeAllowedUnderNotice`)**: Folds `LedgerEntry` transitions (`LedgerGranted`, `LedgerWithdrawn`, `LedgerRefused`) against `PurposePolicy` definitions into `EffectivePurpose` authorization states with notice-version staleness detection (`StaleNotice`). `IsPurposeAllowedUnderNotice` denies consent given under an older notice; `IsPurposeAllowed` ignores the notice version.

```go
import "github.com/abeta-dev/go-app-kit/consent"

receipt, _ := consent.NewReceipt("org-1", "subj-1", "actor-1", "ann-1", consent.DecisionConsented,
    consent.WithIPHash(consent.HMACIP("203.0.113.10", ipKey)))
summary := consent.Summarize([]consent.Receipt{receipt}, 10)
```

---

### 10. `dataport` - Staged CSV Data Migration & Lifecycle FSM Engine
Lightweight, generic two-phase CSV ingestion engine built atop `go-libs/csvimport` and `go-libs/fsm` with dry-run validation, FSM-enforced lifecycle transitions (`dry_run` → `committed` → `rolled_back`), and reversible batch rollbacks:
- **Lifecycle FSM (`NewLifecycleMachine`, `Status`)**: Strictly allows `StatusDryRun` → `StatusCommitted` (`ActionCommit`) and `StatusCommitted` → `StatusRolledBack` (`ActionRollback`), rejecting illegal or terminal transitions with `ErrInvalidTransition`.
- **Two-Phase Staged Engine (`NewEngine`, `DryRun`, `Commit`, `Rollback`)**: Parses bounded CSV streams with UTF-8 BOM handling and column aliases, collects 1-based `RowException` reports without mutating live data, blocks commits with `ErrHasRowExceptions` unless `CommitOptions{SkipInvalid: true}` is set (and requires non-empty records via `ErrNoValidRows`), records `CommittedIDs`, and executes compensating rollbacks.
- **Concurrency & Defensive Isolation (`JobStore`, `NewMemoryJobStore`)**: Thread-safe in-memory adapter deep-cloning slices and timestamps alongside per-job transition serialization in `Engine[T]`.

```go
import (
    "github.com/abeta-dev/go-app-kit/dataport"
    "github.com/abeta-dev/go-libs/csvimport"
)

store := dataport.NewMemoryJobStore()
engine, _ := dataport.NewEngine(store, validateAccountRow)

dryRun, _ := engine.DryRun(ctx, reader, dataport.DryRunOptions{
    Dataset:    "accounts",
    Filename:   "accounts.csv",
    CSVOptions: csvimport.DefaultOptions(),
})
committed, _ := engine.Commit(ctx, dryRun.Job.ID, dryRun.ValidRecords, persistFn, dataport.CommitOptions{})
_, _ = engine.Rollback(ctx, committed.ID, "duplicate upstream extract", revertFn)
```

---

### 11. `avscan` - Pluggable Malware & Antivirus Scanner
Zero-dependency malware scanning port (`Scanner`) with a production ClamAV TCP / Unix domain socket (`zPING` / `zINSTREAM`) adapter (`ClamAVScanner`) and bounded `NoopScanner` / `FuncScanner` adapters:
- **Fail-Closed Defaults (`NewClamAVScanner`, `WithFailOpen`)**: Defaults to fail-closed (`false`); detected malware (`ErrInfected` — including early `FOUND` replies after mid-stream write errors), oversized streams (`ErrMaxSizeExceeded`), malformed daemon replies (`ErrInvalidResponse`), and caller context cancellations never fail open even when `WithFailOpen(true)` is configured for daemon outages.
- **Pooled Bounded Streaming & Immediate Cancellation**: Reuses `4 + chunkSize` frame buffers via `sync.Pool`, clamps chunks within `[MinChunkSize, MaxChunkSize]` (`1 KiB..1 MiB`), enforces overflow-safe `WithMaxBytes`, caps responses at `MaxResponseBytes` (`4096`), and interrupts in-flight sockets immediately via `context.AfterFunc`.

```go
import "github.com/abeta-dev/go-app-kit/avscan"

scanner, _ := avscan.NewClamAVScanner("127.0.0.1:3310",
    avscan.WithDialTimeout(3*time.Second),
    avscan.WithMaxBytes(10*1024*1024),
)
if err := scanner.Ping(ctx); err == nil {
    res, err := scanner.Scan(ctx, uploadReader)
    _, _ = res, err
}
```

---

### 12. `linkpreview` - SSRF-Hardened OpenGraph & HTML Link Metadata Fetcher
Lightweight OpenGraph, Twitter Card, and HTML link metadata fetcher (`Fetcher`, `HTTPFetcher`, `NewFetcher`, `CachedFetcher`, `NewCachedFetcher`), persisted preview sanitizer (`SanitizePreview`), and prose URL extractor (`ExtractFirstURL`) built atop `go-libs/urlguard` and the Go standard library:
- **Defense-in-Depth SSRF Protection, Custom Dialers & Host Skip Policies**: Enforces `urlguard.Validate` (with HTTPS-only override via `urlguard.WithAllowedSchemes("https")`), `urlguard.SafeDialFunc` (DNS-rebinding defense wrapping both the default dialer and custom `WithDialFunc` with ambient HTTP proxies, `Dial`/`DialTLS`, and auto-compression disabled, failing closed on non-`*http.Transport` custom transports), `urlguard.SafeCheckRedirect`, single-label hostname rejection, redirect credential stripping (`Authorization`, `Cookie`, `Proxy-Authorization`), and `WithSkipHosts` / `WithHostPolicy` domain-only fallbacks with zero outbound calls.
- **Bounded LRU Caching, Singleflight, Head Scanning & Hygiene**: Wraps any `Fetcher` in `NewCachedFetcher` (bounded LRU `WithCacheMaxEntries`, separate `WithPositiveTTL`/`WithNegativeTTL`, `WithCacheClock`, context-cancelable singleflight coalescing), bounds raw wire and single-stream `gzip` bytes to `WithMaxBodyBytes` (`256 KiB` default), stops at real `</head>` / `<body>` boundaries outside comments, `<script>`, `<style>`, `<title>`, and inert `<template>` subtrees in strict `O(N)` time, strips control chars & Unicode BiDi runes (`SanitizePreview`), extracts prose URLs preserving balanced parentheses (`ExtractFirstURL`), and re-validates resolved `CanonicalURL`, `ImageURL`, and `FaviconURL` fields (`http`/`https` only).

```go
import "github.com/abeta-dev/go-app-kit/linkpreview"

fetcher, _ := linkpreview.NewFetcher(
    linkpreview.WithTimeout(5*time.Second),
    linkpreview.WithMaxBodyBytes(256*1024),
    linkpreview.WithMaxRedirects(5),
)
preview, err := fetcher.Fetch(ctx, "https://example.com")
_, _ = preview, err
```

---

### 13. `lgtmclient` - SSRF-Hardened LGTM Stack Health Prober, Query Client & Host Metrics Reader
Lightweight observability client (`Client`, `New`, `Endpoints`) built atop `go-libs/urlguard` and the Go standard library for probing LGTM stacks (`Prometheus`, `Loki`, `Tempo`, `Alertmanager`, `Grafana`, `OTelCollector`, `Pyroscope`, `NodeExporter`), running bounded PromQL/LogQL/Alertmanager queries, and reading host CPU/memory/load metrics:
- **SSRF-Safe by Default & Opt-In Internal Networks (`WithAllowPrivateNetworks`)**: Validates every configured non-empty endpoint URL via `go-libs/urlguard` (`http`/`https` only, blocking embedded credentials, base-URL query/fragment strings, private/loopback/metadata IPs, single-label hosts, and HTTP redirects) and dials through `urlguard.SafeDialContext`. Callers targeting VPC, Docker, Kubernetes, or loopback stacks opt in explicitly via `WithAllowPrivateNetworks(true)` while keeping scheme, credential, syntax, and redirect guards active.
- **Concurrent Singleflight-Cached Probing, Bounded Queries & Portable Host Metrics**: `ProbeStack(ctx)` probes configured components concurrently (`/-/ready`, `/ready`, `/api/health`, `/`) with bounded draining and short-TTL singleflight caching (`WithCacheTTL`, default `5s`); `QueryPrometheusInstant`, `QueryLokiLogs`, and `ActiveAlerts` bound response sizes (`WithMaxResponseBytes`, default `2 MiB`) and redact upstream URLs/bodies from errors; `ReadHostStats(ctx)` scrapes `NodeExporter` Prometheus text exposition first and falls back cleanly to kernel-confined `os.OpenRoot(procRoot)` reads of Linux `meminfo`, `loadavg`, and `stat` (`WithProcRoot` injectable for macOS/Linux unit tests).

```go
import "github.com/abeta-dev/go-app-kit/lgtmclient"

client, _ := lgtmclient.New(
    lgtmclient.Endpoints{
        Prometheus:   "http://127.0.0.1:9090",
        Loki:         "http://127.0.0.1:3100",
        Alertmanager: "http://127.0.0.1:9093",
        NodeExporter: "http://127.0.0.1:9100",
    },
    lgtmclient.WithAllowPrivateNetworks(true),
    lgtmclient.WithCacheTTL(5*time.Second),
)
health, _ := client.ProbeStack(ctx)
samples, _ := client.QueryPrometheusInstant(ctx, `up`)
host, _ := client.ReadHostStats(ctx)
_, _, _ = health, samples, host
```

---

### 14. `upload` - Staged Secure Upload Pipeline, AV Scanning & Legal-Hold GC
Generic, multi-consumer two-phase upload pipeline (`Pipeline`, `NewPipeline`, `Stage`, `Complete`), antivirus scan worker (`ScanWorker`, `ProcessScan`), and legal-hold-aware garbage collector (`GCWorker`, `RunOnce`, `Delete`) built atop `go-libs/fileguard` and pure stdlib ports (`Store`, `MemoryStore`, `ObjectStore`, `PostPresigner`, `AVScanner`, `LegalHoldChecker`):
- **R2-Safe Presigning & TOCTOU-Safe Promotion**: `Stage` validates filename/MIME/size against non-overlapping staging/final prefixes and selects `PresignPost` when supported, falling back automatically to Content-Length-bound `PresignPutWithLength` on Cloudflare R2 or non-POST stores. `Complete` inspects bounded staged bytes via `fileguard.Verifier`, checks optional client `ExpectedSHA256` in constant time, runs optional `MetadataStripper`, promotes atomically with `expectedSHA256`, transitions to `StatusScanning` or `StatusClean`, and optionally invokes `EnqueueScan`.
- **Fail-Closed AV Scanning & Legal-Hold GC**: `ScanWorker` streams promoted objects within strict `MaxScanBytes` limits, marks clean verdicts `StatusClean`, quarantines/deletes (or relocates to `QuarantinePrefix`) infected payloads (`ErrMalwareDetected`), and leaves records in `StatusScanning` on transient scanner errors (`ErrScannerUnavailable`). `GCWorker` atomically transitions before storage deletion and treats any `LegalHoldChecker` error as held (`ErrLegalHoldActive`), skipping deletion fail-closed.

```go
import "github.com/abeta-dev/go-app-kit/upload"

store := upload.NewMemoryStore()
pipeline, _ := upload.NewPipeline(upload.PipelineConfig{
    Store:   store,
    Objects: objectStoreAdapter, // wraps storage.ScopedStore
    Policy: upload.Policy{
        AllowedMIMEs:  []string{"image/png", "image/jpeg", "application/pdf"},
        MaxSizeBytes:  10 << 20,
        RequireAVScan: true,
    },
})
staged, _ := pipeline.Stage(ctx, upload.StageRequest{
    OwnerID: "user-1", TenantID: "org-1", Filename: "receipt.pdf",
    DeclaredMIME: "application/pdf", SizeBytes: 4096,
})
_, _ = pipeline.Complete(ctx, upload.CompleteRequest{UploadID: staged.Record.ID})
```

---

### 15. `privacy` - Data-Subject Exporter (GDPR Portability, DPDP Access) & Legal-Hold-Aware Erasure
Zero-dependency data-subject export (`Exporter`, `SectionCollector`, `SectionFunc`; GDPR Article 20 portability, DPDP Act 2023 section 11 access summary, as DPDP has no portability right) and ordered idempotent erasure orchestration (`ErasureOrchestrator`, `LegalHoldChecker`, `ErasureStep`, `StepFunc`) built purely on the Go standard library:
- **Fail-Closed Secret-Leak Audit Guard, Opt-In Value Redaction & Bounded Output (`NewExporter`, `Export`)**: Executes registered section collectors in deterministic registration order, supports opt-in copy-on-write pre-audit string-value redaction (`WithValueRedactor`, `RedactSecretStringValues`, `RedactedPlaceholder`) to scrub embedded API keys or pasted PEM blocks from user-authored text while leaving object keys untouched, iteratively audits every serialized JSON key (nested maps, slices, duplicate keys, camel/snake/kebab variants, and Unicode format-char smuggling) against `DefaultForbiddenKeys()` + `WithForbiddenKeys(...)` failing closed with `ErrSecretLeakDetected` without echoing secret values, enforces hard `WithMaxBytes` caps (`DefaultMaxExportBytes` 25 MiB, `ErrExportTooLarge`) with opt-in deterministic slice-shedding fallback (`WithBudgetTruncation`, `BudgetTruncator`, `ExportManifest.Truncated`), and writes atomic deterministic `FormatJSON` bundles or `FormatZIP` archives (`manifest.json` + sanitized `sections/<name>.json`) returning `ExportManifest` with SHA-256 digests.
- **Fail-Closed Legal Holds & Ordered Idempotent Erasure (`NewErasureOrchestrator`, `Erase`)**: Evaluates every `LegalHoldChecker` before any mutation (`held == true` or checker error blocks with `ErrLegalHoldActive`), executes ordered `ModePseudonymize` and `ModeHardDelete` steps, returns partial `ErasureReport` progress on step failure for safe idempotent retry, and invokes `WithOnStepComplete` / `WithOnComplete` hooks for audit logging, job cancellation, or session revocation.

```go
import "github.com/abeta-dev/go-app-kit/privacy"

exp, _ := privacy.NewExporter(privacy.WithFormat(privacy.FormatZIP))
_ = exp.Register(privacy.NewSectionFunc("profile", collectProfile))
manifest, err := exp.Export(ctx, privacy.Subject{ID: "user-1", TenantID: "t-1"}, &buf)
_, _ = manifest, err

orch, _ := privacy.NewErasureOrchestrator(privacy.WithLegalHoldCheckers(checkDisputes))
_ = orch.RegisterStep(privacy.NewStepFunc("pseudonymize_msgs", privacy.ModePseudonymize, pseudoMsgs))
_ = orch.RegisterStep(privacy.NewStepFunc("delete_prefs", privacy.ModeHardDelete, deletePrefs))
report, err := orch.Erase(ctx, privacy.Subject{ID: "user-1", TenantID: "t-1"})
_, _ = report, err
```

---

### Optional Adapter Submodules

Heavy third-party drivers never enter the root module. They ship as separate Go modules (own `go.mod`, versioned with nested-module tags such as `mongo/vX.Y.Z`) that implement the core ports:

| Submodule | Import Path | Implements |
| :--- | :--- | :--- |
| **`mongo`** | `github.com/abeta-dev/go-app-kit/mongo` | `scheduler.LeaseStore` + `LeaseRenewer` (`LeaseStore`), `outbox.RelayStore` / `Enqueuer` / `Rescheduler` (`OutboxStore` with `EnqueueCoalesceAppend`, `CancelPendingBy*`, `OldestDuePendingAt`), `audit.Store` (`AuditStore` with `AppendWithRetry` and reverse-chronological `ListFiltered`), `notifications.PushDeviceStore` (`PushDeviceStore` with atomic unique `(tenant_id, device_id)` rebinding and DPDP/GDPR `DeleteUserDevices`), `go-libs` `revocation.Backend` + `SubjectRevocationStore` (`RevocationStore`), `runtimesettings.Source` + CRUD (`RuntimeSettingsStore`), single-use SHA-256 TTL `OAuthStateStore`, atomic global/per-user `CacheEpochStore`, `featureflag.Store`, `idempotency.Store`, `Connect`/`Ping`, `MetricsMonitor`, and `IsDuplicateKey`/`IsNotFound` — multi-replica safe on MongoDB (`mongo-driver/v2`, zero `pgx/v5`). See [`mongo/README.md`](mongo/README.md). |
| **`storage/s3`** | `github.com/abeta-dev/go-app-kit/storage/s3` | `storage.Store` + `storage.Copier` + `storage.CrossBucketCopier` (`Store`, `MaxObjectBytes()`, `CacheControl` on `PutWithOptions`/`CopyWithOptions`/`CopyFrom`, opt-in 1-RPC `WithIdempotentDelete`, streaming/spill `Put`, cross-bucket zero-RAM `CopyObject`), fail-closed TLS `NewClient` (`InsecureHTTP`), metadata sanitization (`ErrInvalidMetadata`), browser-safe SigV4 `PresignPutWithOptions` (`OmitContentLengthHeader`) & `PresignPutWithLength`, `PresignPost` (AWS S3/MinIO; use `PresignPutWithLength`/`PresignPutWithOptions` on Cloudflare R2), attachment-safe `PresignGetWithOptions`, and tenant-prefixed `NewScopedStore` (`minio-go/v7`). See [`storage/s3/README.md`](storage/s3/README.md) and root [`storage/storagetest`](storage/storagetest/storagetest.go). |

### Companion Architecture: Indian Statutory Compliance (go-fintech-india)

For pure domain statutory checks, zero-allocation paise arithmetic, and Indian banking/tax validation, developers should import [`github.com/abeta-dev/go-fintech-india`](https://github.com/abeta-dev/go-fintech-india) directly as a companion library:

```go
import (
    "fmt"
    fintech "github.com/abeta-dev/go-fintech-india"
)

// 1. Exact Paise Integer Arithmetic (Zero floating-point inaccuracies)
taxable := fintech.NewMoneyFromFloat(15000.50) // 1500050 paise
cgst := fintech.NewMoney(taxable.Paise() * 9 / 100) // 9% CGST
sgst := fintech.NewMoney(taxable.Paise() * 9 / 100) // 9% SGST
total := taxable.Add(cgst).Add(sgst)
fmt.Println(total.String()) // "17,700.59"

// 2. Statutory GSTIN Mod-36 Checksum Validation
if err := fintech.ValidateGSTIN("27AAPFU0939F1ZV"); err != nil {
    fmt.Printf("Invalid GSTIN: %v\n", err)
}

// 3. Aadhaar UIDAI Verhoeff D5 Dihedral Checksum & Masking
if fintech.IsValidAadhaar("234567890128") {
    fmt.Printf("Masked: %s\n", fintech.MaskAadhaar("234567890128"))
}
```

---

## When, Where, and Why to Use

| Problem | Recommended Module | Why Use It |
| :--- | :--- | :--- |
| **Indian Tax & Banking Compliance** | [`go-fintech-india`](https://github.com/abeta-dev/go-fintech-india) *(Companion)* | Zero dependencies; pure domain statutory primitives for GSTIN mod-36, Aadhaar Verhoeff $D_5$, PAN legal entities, IFSC codes, and integer paise math. |
| **B2B Billing Documents** | `go-app-kit/pdf` | Pre-bundled GST tax invoice & payment receipt templates; in-memory byte rendering with customizable layout. |
| **Cross-Service Dual-Write Safety** | `go-app-kit/outbox` | Atomically commits domain state and events in the same Postgres TX; `SKIP LOCKED` scales poller across $N$ instances. |
| **Multi-Channel User Alerts** | `go-app-kit/notifications` | Unified broker routing to SMTP, Slack, and HMAC-signed webhooks; non-blocking delivery via `workerpool`. |
| **Audit Logging & State Diffing** | `go-app-kit/audit` | Range-partitioned PostgreSQL table; automated JSON state diffing; asynchronous ingestion with append-only triggers. |
| **Large Report & Data Exports** | `go-app-kit/export` | Low-memory streaming CSV writer with Excel UTF-8 BOM support and Brotli/Gzip HTTP compression. |
| **Invoice & Report Archiving** | `go-app-kit/storage` | Zero-leak object storage with SHA-256 content digests, key traversal guards, and HMAC-SHA256 presigned URLs. |
| **Singleton Periodic Cron Jobs** | `go-app-kit/scheduler` | Distributed lease-fenced job runner with panic recovery and graceful in-flight draining. |
| **Document & License Renewal Alerts** | `go-app-kit/expirywatch` | Zero-dependency expiry classification, soonest-first alerts, and compliance scoring. |
| **Policy & Digital Consent Receipts** | `go-app-kit/consent` | Salted SHA-256 IP hashing, immutable decision receipts, and audience response summaries. |
| **Staged CSV Data Migrations** | `go-app-kit/dataport` | Bounded CSV dry-run validation with 1-based row exceptions, FSM-enforced `dry_run -> committed -> rolled_back` transitions, and reversible batch rollbacks. |
| **Upload Malware Scanning** | `go-app-kit/avscan` | Zero-dependency ClamAV TCP (`zPING`/`zINSTREAM`) scanner port with fail-closed defaults, bounded streaming, and immediate `context.AfterFunc` cancellation. |
| **Safe Rich Link Previews** | `go-app-kit/linkpreview` | SSRF-hardened OpenGraph/HTML metadata fetcher atop `go-libs/urlguard` with bounded `</head>` reads, redirect header stripping, and extracted URL sanitization. |
| **LGTM Stack Health & Telemetry Queries** | `go-app-kit/lgtmclient` | SSRF-hardened concurrent LGTM stack prober with singleflight TTL caching, bounded PromQL/LogQL/Alertmanager queries, and `node_exporter` + Linux procfs host metrics reader. |
| **Staged Secure Uploads & Legal-Hold GC** | `go-app-kit/upload` | Two-phase presigned POST/PUT staging (R2-safe fallback), `go-libs/fileguard` magic-byte/archive verification, TOCTOU-safe promotion, AV scan worker, and fail-closed legal-hold GC. |
| **DPDP/GDPR Export & Erasure** | `go-app-kit/privacy` | Zero-dependency deterministic JSON/ZIP data-subject exporter (GDPR portability, DPDP access) with fail-closed secret-leak JSON auditing & byte caps, plus fail-closed legal-hold-aware ordered idempotent erasure orchestration. |

---

## Reference Implementation

A fully working microservice example combining **GST validation, PDF generation, audit recording, transactional outbox, and notifications** is located in [`examples/invoice_service`](examples/invoice_service):

```bash
cd examples/invoice_service
go test -v ./...
```

---

## 📊 Verified Statement Coverage Status

Coverage across packages in `go-app-kit` is measured using Go's statement-level coverage tool (`go test -coverprofile=coverage.out ./...`):

> **Overall Repository Statement Coverage: 100.0%** (Zero data races across `-race`)

| Package | Purpose | Statement Coverage |
|---|---|---|
| `export` | Low-memory streaming CSV exporter with Excel UTF-8 BOM & formula injection protection | **100.0%** |
| `notifications` | Multi-channel notification broker (SMTP, Brevo, Resend tags/ID/`ProviderError`, Web Push VAPID + P-256 validation, FCM HTTP v1, APNs `.p8`, `PushDispatcher.DispatchWithOptions`, `ConsentVersion`, WhatsApp, SMS, Slack, HMAC & Standard/Svix Webhooks, 24h cascade & `*time.Location` quiet-hours deferrer) | **100.0%** |
| `notifications/pgstore` | PostgreSQL `pgx/v5` `PushDeviceStore` adapter (`UNIQUE (tenant_id, device_id)` atomic rebinding, `consent_version`, RFC 8291 P-256 validation, deterministic `device_id` ordering) | **100.0%** |
| `outbox` | Driver-agnostic, `pgx`-free transactional outbox (`RelayStore`, `Enqueuer`, `Rescheduler`, `MemoryStore`, `NormalizeEvent`, `DeferUntil`, `DedupeKey`, `Relay`) | **100.0%** |
| `outbox/pgstore` | PostgreSQL `pgx/v5` transactional outbox adapter (`SKIP LOCKED`, UUID `lease_token` fencing, `Reschedule`, optional `DedupeKey` upsert) | **100.0%** |
| `audit` | Driver-agnostic, `pgx`-free compliance audit trail (`ComputeHashV2`/`VerifyChainV2`/`VerifyChainAcrossEpochsFrom`, `Store`/`ChainLocker`/`NewRecorder`/`MemoryStore`, UUIDv7 ordering, JSON diffing, append-only DDL) | **100.0%** |
| `audit/pgstore` | PostgreSQL `pgx/v5` audit `Store` & `NewRecorder` adapter with `pg_advisory_xact_lock` multi-replica serialization, `DecodeJSONMap`/`DecodeDiff` (`UseNumber()`), and tenant-scoped chain lookups | **100.0%** |
| `pdf` | In-memory HTML-to-PDF compilation & embedded GST invoice templates | **100.0%** |
| `storage` | Zero-leak object storage (memory, atomic 0600 local, `CacheControl`, `Copier`/`OptionCopier`/`CrossBucketCopier`, `MaxObjectBytes()`, dual-scope router, checksum Promote & attachment-safe HMAC presigned URLs) | **100.0%** |
| `storage/storagetest` | Zero-dependency reusable `storage.Store` & `storage.Copier` contract test suite (`RunStoreSuite`) | **100.0%** |
| `scheduler` | Distributed lease-fenced periodic job scheduler with jitter, background `LeaseRenewer`, `WithReleaseOnComplete`, panic recovery & graceful draining | **100.0%** |
| `expirywatch` | Document, certificate, and license expiry evaluator with soonest-first alerts & compliance score | **100.0%** |
| `consent` | Broadcast acknowledgement and digital consent receipts with salted IP hashing & summaries | **100.0%** |
| `dataport` | Staged CSV data migration with dry-run validation, FSM lifecycle transitions & reversible rollbacks | **100.0%** |
| `avscan` | Zero-dependency pluggable malware/antivirus scanner (ClamAV TCP `zPING`/`zINSTREAM`, fail-closed defaults, `NoopScanner`, `FuncScanner`) | **100.0%** |
| `linkpreview` | SSRF-hardened OpenGraph/HTML link metadata fetcher atop `go-libs/urlguard` with bounded `</head>` scanning & URL sanitization | **100.0%** |
| `lgtmclient` | SSRF-hardened LGTM stack health prober, PromQL/LogQL/Alertmanager query client & `node_exporter`/procfs host metrics reader atop `go-libs/urlguard` | **100.0%** |
| `upload` | Staged secure upload pipeline (`Pipeline`, `ScanWorker`, `GCWorker`, `MemoryStore`) atop `go-libs/fileguard` with R2-safe presigning, TOCTOU-safe promotion & fail-closed legal-hold GC | **100.0%** |
| `privacy` | Zero-dependency data-subject exporter (GDPR Art. 20 portability, DPDP Act s.11 access summary) (JSON/ZIP, secret-leak audit guard, `MaxBytes` cap) & fail-closed legal-hold idempotent erasure orchestrator | **100.0%** |
| `examples/invoice_service` | Reference microservice with end-to-end integration test & exact paise math | **100.0%** |
| **Total Statement Coverage** | **Cumulative across all packages** | **100.0%** |

---

## 🤖 AI Agent Skills & Multi-Model Context Routing

`go-app-kit` ships with vendor-neutral **Agent Skills (`SKILL.md`)** and a root **[`AGENTS.md`](AGENTS.md)** router compatible with Claude Code, Google Antigravity, Gemini CLI, OpenAI Codex, Cursor, and Windsurf:

| Skill | Path | Coverage |
| :--- | :--- | :--- |
| **`go-app-kit` (Umbrella)** | [`skills/go-app-kit/SKILL.md`](skills/go-app-kit/SKILL.md) | Package selection, cross-package transactional wiring, and truth gates |
| **`go-app-kit-outbox`** | [`skills/go-app-kit-outbox/SKILL.md`](skills/go-app-kit-outbox/SKILL.md) | PostgreSQL `SELECT FOR UPDATE SKIP LOCKED`, lease fencing, relay worker, dead-letter handling |
| **`go-app-kit-pdf`** | [`skills/go-app-kit-pdf/SKILL.md`](skills/go-app-kit-pdf/SKILL.md) | Pluggable `Renderer` (sandboxed default `NewChromiumRenderer`, `NewPureGoRenderer`), SSRF defense, GST invoice templates |
| **`go-app-kit-notifications`** | [`skills/go-app-kit-notifications/SKILL.md`](skills/go-app-kit-notifications/SKILL.md) | `Broker` routing across SMTP, Brevo, Resend (`NewResendSender`), Web Push (`NewWebPushSender`, `ValidateWebPushSubscription`), FCM HTTP v1 (`NewFCMSender`), APNs (`NewAPNSSender`), `PushDispatcher.DispatchWithOptions`, `notifications/pgstore`, `QuietHours`, `EvaluateCascade` / `EvaluateCascadeWithPush`, `Slack`, `Webhook`, `WhatsApp`, and Indian DLT `SMS` |
| **`go-app-kit-audit`** | [`skills/go-app-kit-audit/SKILL.md`](skills/go-app-kit-audit/SKILL.md) | Partitioned PostgreSQL append-only audit trail (`Recorder`, `Event`), JSON diffing (`ComputeDiff`), and SHA-256 hash-chain verification (`ComputeHash`, `VerifyChain`, `ResolveEventHashes`) |
| **`go-app-kit-export`** | [`skills/go-app-kit-export/SKILL.md`](skills/go-app-kit-export/SKILL.md) | Constant-memory CSV streaming (`StreamHTTP`, `CSVStreamer`), UTF-8 BOM, and formula-injection escaping |
| **`go-app-kit-storage`** | [`skills/go-app-kit-storage/SKILL.md`](skills/go-app-kit-storage/SKILL.md) | Zero-leak object storage (`Store`, `CacheControl`, `Copier`, `OptionCopier`, `CrossBucketCopier`, `NewLocalStore` atomic 0600 filesystem, `NewMemoryStore`, `NewScopedStore` + zero-RAM `Promote`, `ValidateKey`, `storage/storagetest.RunStoreSuite`), SHA-256 digests, and attachment-safe HMAC-SHA256 presigned URLs (`PresignGetWithOptions`, `VerifyPresignedURL`) |
| **`go-app-kit-storage-s3`** | [`skills/go-app-kit-storage-s3/SKILL.md`](skills/go-app-kit-storage-s3/SKILL.md) | Optional `minio-go/v7` S3/R2/MinIO adapter submodule (`NewClient` fail-closed TLS, `Store`, `CacheControl`, `CrossBucketCopier`, `WithIdempotentDelete`, `ErrInvalidMetadata`, streaming/spill `Put`, `PresignPutWithOptions`/`PresignPutWithLength`, `PresignPost`, `PresignGetWithOptions`, tenant-prefixed `NewScopedStore`) |
| **`go-app-kit-scheduler`** | [`skills/go-app-kit-scheduler/SKILL.md`](skills/go-app-kit-scheduler/SKILL.md) | Lease-fenced periodic job scheduler (`Scheduler`, `NewScheduler`, `LeaseStore`, `NewFileLeaseStore` OS flock/PID, `NewMemoryLeaseStore`) |
| **`go-app-kit-expirywatch`** | [`skills/go-app-kit-expirywatch/SKILL.md`](skills/go-app-kit-expirywatch/SKILL.md) | Zero-dependency document/license expiry evaluator (`Evaluate`, `Item`, `Report`, `Alert`, `Status`) |
| **`go-app-kit-consent`** | [`skills/go-app-kit-consent/SKILL.md`](skills/go-app-kit-consent/SKILL.md) | Broadcast acknowledgement & digital consent ledger (`NewReceipt`, `HashIP`, `Summarize`, `Decision`) |
| **`go-app-kit-dataport`** | [`skills/go-app-kit-dataport/SKILL.md`](skills/go-app-kit-dataport/SKILL.md) | Staged CSV data migration & reversible lifecycle FSM (`Engine[T]`, `DryRun`, `Commit`, `Rollback`, `NewLifecycleMachine`, `MemoryJobStore`) |
| **`go-app-kit-avscan`** | [`skills/go-app-kit-avscan/SKILL.md`](skills/go-app-kit-avscan/SKILL.md) | Zero-dependency pluggable malware/antivirus scanner (`Scanner`, `ClamAVScanner`, `NewClamAVScanner`, `zPING`/`zINSTREAM`, `NoopScanner`, `FuncScanner`) |
| **`go-app-kit-linkpreview`** | [`skills/go-app-kit-linkpreview/SKILL.md`](skills/go-app-kit-linkpreview/SKILL.md) | SSRF-hardened OpenGraph/HTML link metadata fetcher (`Fetcher`, `HTTPFetcher`, `NewFetcher`, `Preview`, `go-libs/urlguard` dial/redirect/URL guards) |
| **`go-app-kit-lgtmclient`** | [`skills/go-app-kit-lgtmclient/SKILL.md`](skills/go-app-kit-lgtmclient/SKILL.md) | SSRF-hardened LGTM stack health prober, PromQL/LogQL/Alertmanager query client, and `node_exporter`/procfs host metrics reader (`New`, `Client`, `ProbeStack`, `QueryPrometheusInstant`, `QueryLokiLogs`, `ActiveAlerts`, `ReadHostStats`) |
| **`go-app-kit-upload`** | [`skills/go-app-kit-upload/SKILL.md`](skills/go-app-kit-upload/SKILL.md) | Staged secure upload pipeline (`Pipeline`, `Stage`, `Complete`, `ScanWorker`, `GCWorker`, `MemoryStore`, `go-libs/fileguard`, R2-safe POST/PUT presigning, TOCTOU-safe promotion & fail-closed legal-hold GC) |
| **`go-app-kit-privacy`** | [`skills/go-app-kit-privacy/SKILL.md`](skills/go-app-kit-privacy/SKILL.md) | Zero-dependency data-subject exporter (GDPR Art. 20 portability, DPDP Act s.11 access summary) (`Exporter`, `FormatJSON`/`FormatZIP`, secret-leak audit guard) & fail-closed legal-hold-aware idempotent erasure (`ErasureOrchestrator`, `LegalHoldChecker`, `ErasureStep`) |

Machine-readable LLM context index: [`llms.txt`](llms.txt) (published at [`https://abeta-dev.github.io/go-app-kit/llms.txt`](https://abeta-dev.github.io/go-app-kit/llms.txt)).

---

## 🌐 Abeta Go Ecosystem

| Repository | Architectural Role | Documentation Portal | Go Reference (`pkg.go.dev`) |
| :--- | :--- | :--- | :--- |
| **[`github.com/abeta-dev/go-libs`](https://github.com/abeta-dev/go-libs)** (`v0.24.0`) | Low-level microservice systems engineering (70 foundational packages: `workerpool`, `circuitbreaker`, `ratelimit`, `retry`, `cache`, `cacheepoch`, `compress`, `etag`, `sse`, `urlguard`, `fileguard`, `oauthstate`, `revocation`, `tokenmgr`, `admintoken`, `forwardauth`, `batcher`, `budgetguard`, `obsring`, `runtimesettings`, `idgen`, `buildinfo`, `loopbackguard`, `tenantguard`, `featureflag`, `impersonation`, `piimask`, `cryptoutil`, `fieldcrypto`, `configlayer`, `markdownutil`, `ginmw`, `httpmw`, `httpclient`, `db`, `sqlite`, `rbac`, `jwks`, `telemetry`, `logger`) | [`abeta-dev.github.io/go-libs`](https://abeta-dev.github.io/go-libs/) | [`pkg.go.dev/github.com/abeta-dev/go-libs`](https://pkg.go.dev/github.com/abeta-dev/go-libs) |
| **[`github.com/abeta-dev/go-fintech-india`](https://github.com/abeta-dev/go-fintech-india)** (`v0.17.0`) | Zero-dependency Indian FinTech & statutory compliance engine (31 domain files: GSTIN mod-36, PAN, Aadhaar Verhoeff $D_5$, IFSC, VPA/UPI, overflow-safe `Money` paise math, stateless & inclusive GST/CGST Rule 35/Section 170 rounding & GST 2.0 `GSTSlab40`, TDS incl. `CalculateBaseTDS`/Section 194R/Rule 119A(c) & FY-aware thresholds, ITA 1961 ↔ ITA 2025 `taxref`, Section 80G/133 cash donations, treasury cash runway & FY cashflow projections, EPF/ESIC, Form 24Q, Tally Prime XML, PII redaction, IST-to-UTC `FinancialYear.BoundsUTCIST` & AP/AR aging) | [`abeta-dev.github.io/go-fintech-india`](https://abeta-dev.github.io/go-fintech-india/) | [`pkg.go.dev/github.com/abeta-dev/go-fintech-india`](https://pkg.go.dev/github.com/abeta-dev/go-fintech-india) |
| **[`github.com/abeta-dev/go-app-kit`](https://github.com/abeta-dev/go-app-kit)** (`v0.28.0`) | Enterprise application infrastructure (15 core packages + `audit/pgstore`, `notifications/pgstore` & `outbox/pgstore` adapters + `mongo` & `storage/s3` submodules: driver-agnostic `outbox`, Chromium/pure-Go `pdf`, multi-channel `notifications` with Web Push VAPID/FCM HTTP v1/direct APNs HTTP/2 `.p8`/PostgreSQL `notifications/pgstore`/Resend custom headers & webhook parser/Brevo/Standard Webhooks & Svix/24h cascade/quiet hours, compliance `audit` with SHA-256 `ComputeHashV2`/`VerifyChainV2`, streaming CSV `export`, `CacheControl`/RFC 5987/`CrossBucketCopier`/atomic/dual-scope/presigned `storage`, jittered lease-renewing `scheduler`, `expirywatch`, `consent` ledger, staged CSV migration `dataport`, zero-dep ClamAV `avscan`, SSRF-hardened cached `linkpreview`, SSRF-hardened LGTM stack prober/query/host-metrics `lgtmclient`, staged secure `upload` pipeline, and zero-dep DPDP/GDPR `privacy`) | [`abeta-dev.github.io/go-app-kit`](https://abeta-dev.github.io/go-app-kit/) | [`pkg.go.dev/github.com/abeta-dev/go-app-kit`](https://pkg.go.dev/github.com/abeta-dev/go-app-kit) |
| **[`github.com/abeta-dev/cloud-native-observability`](https://github.com/abeta-dev/cloud-native-observability)** (`v0.7.0`) | Production OpenTelemetry, Prometheus, Grafana, Loki, Tempo, and Kubernetes observability reference stack for Go microservices | [`abeta-dev.github.io/cloud-native-observability`](https://abeta-dev.github.io/cloud-native-observability/) | [`github.com/abeta-dev/cloud-native-observability`](https://github.com/abeta-dev/cloud-native-observability) |

---

## Verification & Quality Gates

Run the full verification suite locally:

```bash
# Run Bash 3.2 compatibility, TruffleHog secret scan, leaf-import isolation,
# strict N+2 deprecation window gate, 100.0% coverage gate, and version/symbol/doc truth gate
./scripts/test_bash_compat.sh
./scripts/check_secrets.sh
./scripts/check_leaf_imports.sh
./scripts/check_deprecation.sh
./scripts/check_coverage.sh
./scripts/check_version.sh

# Verify optional adapter submodules (isolation, race, coverage; REQUIRE_INTEGRATION=1 + MONGO_TEST_URL for live MongoDB)
./scripts/check_submodules.sh

# Run Module Code-Owner Agent automated PR review
./scripts/module_agent_review.sh --base origin/main --head HEAD

# Run all tests with race detector
make test-race

# Verify release/module provenance and a proxy-only isolated consumer
make verify-release-baseline

# Run linter
make lint

# Run Go vulnerability scanner
make vulncheck
```

- **Leaf-Import & Dependency Isolation Gate ([`scripts/check_leaf_imports.sh`](scripts/check_leaf_imports.sh))**: Guarantees zero cross-package sibling coupling across all 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`) and verifies in isolated temporary `go.mod` sandboxes that importing any of the 15 core packages never pulls `pgx`, `gin`, or `go-fintech-india` into a consumer's dependency graph or `go.sum`, and importing `audit/pgstore`, `notifications/pgstore`, or `outbox/pgstore` never pulls `gin` or `go-fintech-india`.
- **Strict `N + 2` Minor-Release Deprecation Window Gate ([`scripts/check_deprecation.sh`](scripts/check_deprecation.sh) & [`docs/VERSIONING.md`](docs/VERSIONING.md))**: Enforces that every `// Deprecated:` annotation in non-test `.go` files follows `// Deprecated: Since vX.Y.Z (remove in >= vA.B.C). Use <Replacement> instead.` with at least a 2-minor-release deprecation window (`N + 2`), and verifies against the previous Git release tag that no deprecated symbol is removed before `CHANGELOG.md` reaches `>= vA.B.C`.

---

## Known Limitations

- **PDF Generation**: `Generate` without `WithRenderer` uses a shared sandboxed `pdf.ChromiumRenderer` (requires a Chrome/Chromium binary in `$PATH`, `CHROMIUM_PATH`, or `CHROME_PATH`; otherwise `ErrNoRendererAvailable`). For zero-binary environments, pass `pdf.WithRenderer(pdf.NewPureGoRenderer())`. The legacy `WkhtmlRenderer` / `NewWkhtmlRenderer` were removed.
- **Outbox Storage**: Requires PostgreSQL 12+ for `FOR UPDATE SKIP LOCKED` concurrency support.
- **Email Sending**: Uses standard Go `net/smtp` without connection pooling.

---

## License

MIT License. See [LICENSE](LICENSE) for details.
