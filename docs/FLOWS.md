# End-to-End Execution Flows — `go-app-kit` (`v0.20.0`)

> **Step 3 of the Mandatory Grounding Order** (`AGENTS.md` -> `docs/ARCHITECTURE.md` -> **`docs/FLOWS.md`** -> `skills/*/SKILL.md` -> `docs/CODEGRAPH.md` -> targeted source reads only for verification).

This document traces the runtime flows across all 13 packages (and `audit/pgstore` / `outbox/pgstore` adapters) in `github.com/abeta-dev/go-app-kit` (`v0.20.0`, Go `1.26.0`) so agents understand concurrency, fencing, atomicity, and failure paths before reading source files.

---

## 1. Transactional Outbox & Lease-Fenced Relay (`outbox`)

```mermaid
sequenceDiagram
    participant Svc as Domain Service
    participant PG as PostgreSQL (outbox_events)
    participant Relay as outbox.Relay
    participant Bus as Message Broker (Publisher)

    Svc->>PG: BEGIN Tx -> INSERT business row + outbox/pgstore.Store.Insert(tx, event) -> COMMIT
    loop Poll interval
        Relay->>PG: FetchPendingBatch: SELECT ... FOR UPDATE SKIP LOCKED\nSET status='processing', lease_token=UUID, lease_expires_at=now+TTL
        PG-->>Relay: Claimed []Event (with lease_token)
        Relay->>Bus: Publisher.Publish(ctx, event)
        alt Publish succeeds
            Relay->>PG: MarkPublished(id, lease_token) (fenced WHERE lease_token=$2)
        else Publish fails & retries remain
            Relay->>PG: MarkFailed(id, lease_token, next_retry_at with full jitter)
        else Max retries exhausted or MarkNonRetryable
            Relay->>PG: MarkFailed -> StatusDeadLetter (fenced WHERE lease_token=$2)
        end
    end
```

- **Fencing, Backoff & Deferral guarantees**: If a worker stalls past `lease_expires_at` and a second worker reclaims the row with a new `lease_token`, the stale worker's `MarkPublished`/`MarkFailed`/`Reschedule` returns `ErrLeaseExpired` and cannot corrupt state. Retry delays default to `BackoffWithJitter` and can be overridden cleanly via optional `RelayConfig.BackoffFunc` (clamping negative durations to `0`, capping overflow durations at 30 days, recovering panics cleanly, and skipping backoff computation on terminal dead-letter failures). Returning `outbox.DeferUntil(at, reason)` causes `Relay` to invoke optional `Rescheduler.Reschedule` (without incrementing `retry_count`, falling back gracefully to `MarkFailed(..., finalFail=false)` if unsupported). `MemoryStore` and `outbox/pgstore` (`WithDedupeKeySupport(true)`) coalesce duplicate pending writes sharing `Event.DedupeKey`; when `outbox/pgstore.Store` runs on a caller `pgx.Tx`, `MarkFailed` and `Reschedule` wrap the primary dedupe-conflict `UPDATE` in a nested `SAVEPOINT` (`pgx.Tx.Begin`/`Commit`/`Rollback`) so `SQLSTATE 23505` fallback recovery never aborts the outer transaction with `SQLSTATE 25P02`.

---

## 2. HTML-to-PDF Rendering Flows (`pdf`)

### Path A: `ChromiumRenderer` (Rich CSS / `@page` Invoices)
1. Acquire bounded concurrency semaphore slot (respecting `ctx` cancellation).
2. Resolve Chrome/Chromium binary via configured path or `FindChromiumBinary()`.
3. Start an **ephemeral `127.0.0.1:0` loopback HTTP server** serving the rendered HTML string with a random single-use path token (SSRF isolation: avoids `file://` local disk reads and blocks untrusted relative file access).
4. Execute headless Chromium with `--print-to-pdf=<tmpfile>` pointing at the loopback URL under `ctx` timeout.
5. Read the generated PDF bytes into `*bytes.Buffer`, clean up the temp file, shut down the loopback server, and release the semaphore.

### Path B: `PureGoRenderer` (Zero External Binaries / Air-Gapped / Desktop)
1. Validate input size bounds (10 MiB default, `ErrPureGoLimitExceeded`), strip ignored HTML sections (`<!-- -->`, `<style>`, `<script>`, `<head>`) in a single `O(N)` tag-boundary pass preserving `<header>`, and parse HTML block/heading/table structure (`Render`) or plain-text lines (`RenderLines`) in pure Go (`0` external processes), transliterating currency/punctuation (`₹` → `INR `, `€` → `EUR `, `£` → `GBP `, em/en dashes, curly quotes).
2. Paginate within safety bounds (1000 pages default, `ErrPureGoLimitExceeded`) and emit deterministic PDF 1.4 object streams (with optional `"Page N of M"` footers via `WithPureGoPageNumbers`), exact byte-offset xref table, and trailer directly into bytes or `*bytes.Buffer`.

---

## 3. Atomic Local Object Storage & HMAC Presigned URLs (`storage`)

### `LocalStore.Put(ctx, key, r, meta)`
1. `ValidateKey(key)` rejects empty keys, `..`, leading/trailing `/`, backslashes, and null bytes.
2. Enforces optional max-object-size guard via `io.LimitReader`.
3. Creates parent directories (`0700`) and writes payload to a sibling temp file (`0600`) while computing the streaming SHA-256 digest.
4. Calls `fsync` on temp file, closes, and atomically swaps into place with `os.Rename`.
5. Atomically writes companion `.meta` JSON sidecar (content type, size, checksum, custom metadata) via the same temp+`0600`+rename sequence.

### Dual-Scope Isolation & Staged Promotion (`ScopedStore` + `Copier` / `CrossBucketCopier`)
1. `NewScopedStore(publicStore, privateStore, opts...)` enforces non-overlapping prefix routing (`public/` -> `publicStore`, `private/` -> `privateStore`), rejecting unscoped keys and private `PublicURL` lookups with `ErrScopeViolation`.
2. `ScopedStore.Promote(ctx, srcKey, dstKey, expectedSHA256)` validates both keys/scopes; when `srcKey` and `dstKey` share a backing store implementing `Copier` (using `OptionCopier.CopyWithOptions` on cross-scope `Cache-Control` rewrites) OR when `dstStore` implements `CrossBucketCopier` and `dstStore.CanCopyFrom(srcStore)` is true (e.g., distinct-bucket S3/R2 stores sharing one client, falling back to streaming if a private `CrossBucketCopier` has no `DefaultCacheControl()`), it enforces `dstStore.MaxObjectBytes()` (falling back if `SizeBytes < 0`), trusts `Head().SHA256Hex` for `expectedSHA256` ONLY when both stores implement `VerifiedSHA256Store` (`MemoryStore`, `LocalStore`, NOT mutable S3 `x-amz-meta-sha256`), executes a zero-RAM server-side `Copy`/`CopyWithOptions`/`CopyFromStore` (never leaking `public, ...` headers onto `private/` destinations — defaulting unset private destinations to `"private, no-store"` and clearing source `Cache-Control` on unset `private -> public` promotions), re-verifies the destination digest against TOCTOU mutation (cleaning up unverified or mismatched destinations under a bounded `context.WithoutCancel` timeout including on post-`Copy` `Head` errors and propagating cleanup `Delete` failures), and deletes the staged source; otherwise it fails fast on honest `SizeBytes > maxBytes`, streams through a bounded `4 MiB` in-memory threshold spilling larger payloads to an owner-only `0600` temporary file (released immediately after `Put` via `sync.Once` cleanup) while hashing via `io.TeeReader` for constant-time SHA-256 verification (`ErrChecksumMismatch`) + `Put` (enforcing the exact same cross-scope `Cache-Control` isolation rules) + `Delete`.

### Presigned URL Flow (`PresignGet`, `PresignPut`, `PresignGetWithOptions`, `PresignPutWithLength`, `PresignPutWithOptions`, `PresignPost`, `VerifyPresignedURL`)
1. `PresignGet` / `PresignPut` signs `(method, key, contentType, expiresUnix)` using constant-time HMAC-SHA256 and returns a signed `PresignedURL`.
2. `PresignGetWithOptions` (package-level and on `MemoryStore`, `LocalStore`, and `ScopedStore`) formats RFC 5987 `Content-Disposition` headers via `go-libs/httputil.FormatContentDisposition` (ASCII fallback + `filename*=UTF-8''...` for non-ASCII while stripping CRLF, BiDi, quotes, semicolons, and traversal paths) and binds `response-content-disposition` and `response-content-type` inside the canonical HMAC-SHA256 signature. `ScopedStore` also forwards `PresignPutWithLength`, `PresignPutWithOptions`, and `PresignPost` to capable backing stores (returning `ErrUnsupportedOperation` when unsupported).
3. Inbound HTTP endpoints verify via `storage.VerifyPresignedURL` (or `(*LocalStore).VerifyPresignedURL` / `(*MemoryStore).VerifyPresignedURL`), returning `ErrInvalidSignature` on tampered signatures, CRLF injection, malformed queries, or duplicate signed query parameters (HPP), and `ErrInvalidExpiry` on expired timestamps.

---

## 4. Local OS `flock` & Distributed Lease-Fenced Scheduling (`scheduler`)

```mermaid
flowchart LR
    Tick["Ticker fires\n(job interval)"] --> Acq["1. LeaseStore.TryAcquire\n(FileLeaseStore: OS flock + 0600 PID JSON\nor MemoryLeaseStore / PG)"]
    Acq -->|Lease held by active peer| Skip["Skip tick\n(no overlapping run)"]
    Acq -->|Acquired| Run["2. RunOnce with panic recovery\n(convert panic -> error)"]
    Run --> Err{"Error?"}
    Err -->|Yes| EH["Forward to WithErrorHandler"]
    Err -->|No| Rel["3. Release lease\n(unlock + remove PID/lease)"]
    EH --> Rel
```

- **`FileLeaseStore` crash recovery**: Holds an OS-level advisory lock (`flock` on Unix) over `<dir>/<job>.lock` alongside a `0600` JSON lease file containing `{holder_id, pid, expires_at}`. If a process crashes (`SIGKILL`), the OS automatically releases the `flock` and expired/dead-PID leases are reclaimed cleanly by the next process.
- **Jitter, Background Lease Renewal & Release-on-Complete**: Configuring `WithJitter(maxJitter)` staggers startup and inter-tick sleeps across replicas to avoid thundering herds. When `LeaseStore` implements optional `LeaseRenewer`, `RunOnce` spawns a cleanly drained background renewal goroutine (default `LeaseTTL / 3` or `WithLeaseRenewInterval`) that cancels the job context if the lease is lost. `WithReleaseOnComplete(true)` explicitly calls `LeaseStore.Release` immediately after job completion.
- **Graceful shutdown**: Canceling `ctx` passed to `Scheduler.Start(ctx)` stops new ticks and waits for all in-flight jobs to drain before returning.

---

## 5. Multi-Channel Notifications (`notifications`)

1. `Broker.RegisterSender(sender)` binds channel implementations (`Email`, `Brevo`, `Resend`, `WebPush`, `FCM`, `WhatsApp`, `SMS`, `Slack`, `Webhook`).
2. `Broker.Send(ctx, msg)` dispatches synchronously to all selected channel senders; `Broker.SendWithFallback(ctx, msg, chain)` attempts candidate channels in priority order and returns the first channel that succeeds.
3. `Broker.SendAsync(ctx, msg)` deep-clones message slices/maps/attachments and submits work to a bounded internal workerpool (mapping closed-pool races to `ErrBrokerClosed`); `Broker.Close()` drains queued notifications cleanly.
4. `NewWebPushSender(cfg)` validates every browser push endpoint via `ValidateWebPushEndpoint` (`go-libs/urlguard` + `DefaultWebPushAllowedHosts`), encrypts bounded `PushPayload` JSON (`<= 4096` bytes via `MarshalBounded`) using pure-stdlib RFC 8291 `aes128gcm` (`EncryptWebPushPayload`), signs RFC 8292 ES256 VAPID headers (`SignVAPIDHeader`), dials through `urlguard.SafeDialContext` with redirects disabled, and translates HTTP `404`/`410` responses into `ErrDeviceUnregistered`. `NewFCMSender(cfg)` dispatches to FCM HTTP v1 using pure-stdlib RS256 OAuth2 bearer tokens (`NewServiceAccountTokenProvider`) with Android channel, APNs, and webpush options, mapping `UNREGISTERED` responses to `ErrDeviceUnregistered`.
5. `NewPushDispatcher(store, webPush, fcm, opts...)` lists active tenant/user devices, defers non-urgent pushes when `QuietHours.IsQuiet` is true (bypassing for `PriorityHigh`/`PriorityCritical` or `"security"` category), fans out across `web_vapid` and FCM transports, and automatically calls `store.RevokeDevice` whenever a delivery fails with `ErrDeviceUnregistered`.
6. `NewResendSender(cfg, opts...)` posts pure-stdlib JSON requests to `POST /emails` with Bearer auth, optional HTML (`HTMLBody` or `Metadata["html"]`), `reply_to`, `Idempotency-Key` header, custom email `Headers` (`WithDefaultHeaders` / `DefaultHeaders` + per-message `Metadata["header:<Name>"]` with `ErrResendInvalidHeader` rejecting reserved RFC 5322/MIME/HTTP headers, CR/LF, Unicode C1/BiDi controls, and oversized counts/lengths), `DefaultTags` + `Metadata["tags"]`/`Metadata["tag:<name>"]` tags, attachments, `SendWithResult` / `OnSent` provider message `id` capture, and structured PII-free `*ProviderError` responses (never echoing raw upstream bodies into error strings).
7. `NewQuietHours(start, end, defaultTZ)` evaluates recipient-local quiet windows (`IsQuiet`/`IsQuietIn`, `NextAllowedTime`/`NextAllowedTimeIn`) across daytime, overnight wrap-around, and DST spring-forward/fall-back transitions, deferring non-urgent alerts to the exact UTC instant when quiet hours end (falling back cleanly to `DefaultTimezone`, then `time.UTC`).
8. Outbound webhooks sign `timestamp.payload` with HMAC-SHA256; receivers verify custom webhooks via `WebhookVerifier.Verify` and Standard Webhooks / Svix webhooks (`whsec_<base64>` secrets, `webhook-*` or `svix-*` headers, space-delimited `v1,<base64>` key-rotation signatures) via `StandardWebhookVerifier` / `VerifyStandardWebhook` with constant-time HMAC-SHA256 and configurable replay windows, and verify+decode Resend delivery/bounce/complaint payloads via `VerifyAndParseResendWebhook` / `ParseResendWebhookEvent` (`ResendWebhookEvent.IsPermanentSuppression`, enforcing size bounds pre-HMAC and omitting raw JSON values from errors).
9. `EvaluateCascadeWithPush(now, window, hasActivePush, urgent, policy)` and `EvaluateCascade(now, window, urgent, policy)` prioritize zero-cost `ChannelPush` and 24-hour free WhatsApp session / in-app / email delivery and only fall back to paid `ChannelWhatsAppTemplate` or `ChannelDLTSMS` when policy allows urgent paid delivery.

---

## 6. Hash-Chained Compliance Audit Trail & Tamper Verification (`audit`)

1. Domain service constructs `audit.NewEvent(ctx, action, entityType, entityID, before, after)` (monotonic UUIDv7 ID, UTC microsecond timestamp, `Diff: nil` on no-op updates, optional `TenantID`).
2. `ComputeDiff(before, after)` generates a structured field-level change map.
3. `audit.NewRecorder(store, opts...)` (backed by `audit/pgstore.NewStore`, `audit.NewMemoryStore`, `mongo.AuditStore`, or custom `audit.Store` adapters) acquires a per-tenant context-cancelable ref-counted semaphore (no cross-tenant head-of-line blocking) and, when the store implements `ChainLocker` (`audit/pgstore.Store` over `*pgxpool.Pool`/`*pgx.Conn` or `WithAdvisoryLock(true)`), opens a PostgreSQL transaction guarded by 64-bit table-namespaced `SELECT pg_advisory_xact_lock(hashtextextended('audit:<table>:' || tenant_id, 0))` (rolling back failures under a bounded `context.WithoutCancel` timeout). Inside the lock it loads the tail anchor via `TailLoader.LastTail(ctx, tenantID)` (or `store.LastHash`), clamps skewed replica `(CreatedAt, ID)` strictly ahead of the persisted tail, computes the Strategy-dispatched length-prefixed canonical `ComputeHashV2` (authenticating `MetadataHashEpochKey` and normalizing JSON numbers via `UseNumber()` + `O(N)` decimal canonicalization for `int64 > 2^53` and PostgreSQL JSONB decimal parity) or legacy `ComputeHash` (`WithHashVersion(HashVersionV1)`), stamps `Metadata[MetadataHashVersionKey]` unconditionally, persists via `store.Append(ctx, event)`, and **only advances tail state after persistence commits cleanly** (invalidating the per-tenant cache on error so non-`ChainLocker` stores recover cleanly, and never letting explicit caller `PrevHash` hijack the live tail cache).
4. Compliance verifiers call `VerifyChainV2(events, initialPrevHash)`, `VerifyChain` (legacy v1-only), `VerifyChainAcrossEpochs(events, initialPrevHash)`, or paginated `VerifyChainAcrossEpochsFrom(events, prev.LastHash, prev.FinalVersion)` (rejecting invalid non-zero `initialVersion`, struct-vs-metadata hash conflicts, and any monotonic `HashVersion` downgrade with `ErrHashVersionDowngrade`): `ResolveEventHashes` extracts `(prevHash, hash)`, the codec registry resolves the digest format, and each link and recomputed SHA-256 digest is checked via `subtle.ConstantTimeCompare`, returning a `ChainVerification` with `FinalVersion`, `LastHash`, `FailedIndex`, `FailedEventID`, `ExpectedHash`, `ActualHash`, and sentinel errors (`ErrEmptyHash`, `ErrPrevHashMismatch`, `ErrHashMismatch`, `ErrUnsupportedHashVersion`, `ErrHashVersionDowngrade`).

---

## 7. Constant-Memory Streaming Compressed CSV Export (`export`)

1. `StreamHTTPCompressed[T]` inspects `Accept-Encoding` via `NegotiateEncoding` (RFC 9110 q-values: `br` -> `gzip` -> identity) and borrows a pooled encoder writer; `RenderCSVBytes[T]` renders directly to an in-memory byte slice.
2. Sanitizes `Content-Disposition` filename (stripping `;`, quotes, path separators, whitespace-padded traversal basenames, ASCII/Unicode C1 control chars, and Unicode format/BiDi overrides) and optionally emits UTF-8 BOM for Excel compatibility.
3. `CSVStreamer[T]` and `SanitizeCSVRow` apply hardened CWE-1236 formula escaping (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, `|`, `%`) after stripping leading ASCII/Unicode controls, Unicode spaces, and all Unicode format (`unicode.Cf`) characters (zero-width, BiDi, soft hyphen, BOM), while preserving only strict finite negative decimals without leading control chars.

---

## 8. Document & License Expiry Evaluation (`expirywatch`)

1. Caller supplies `[]expirywatch.Item`, reference clock `now`, and `warningWindow` to `expirywatch.Evaluate`.
2. Each item is classified into `StatusPending` (`ExpiresAt == nil`/zero), `StatusExpired`, `StatusExpiring`, or `StatusVerified` with deterministic `DaysLeft`.
3. Expiring and expired records emit `Alert` entries sorted soonest-first, paired with aggregate `CompliancePct` (`0..100`).

---

## 9. Broadcast Acknowledgement & Digital Consent Receipts (`consent`)

1. Hash caller IP with tenant salt via `consent.HashIP(ip, salt)` (never store raw IP).
2. Construct immutable receipt via `consent.NewReceipt(orgID, subjectID, actorID, resourceID, decision, opts...)` validating `DecisionAcknowledged`, `DecisionConsented`, or `DecisionDeclined`.
3. Aggregate audience progress via `consent.Summarize(receipts, totalAudience)` returning counts and `ResponseRatePct`.
4. Fold append-only purpose-scoped `LedgerEntry` transitions (`LedgerGranted`, `LedgerWithdrawn`, `LedgerRefused`) against `PurposePolicy` definitions via `consent.FoldLedger` and `consent.IsPurposeAllowed` (failing closed on empty policy codes) to compute `EffectivePurpose` authorization and `StaleNotice` status.

---

## 10. Staged CSV Migration & Reversible Lifecycle FSM (`dataport`)

1. **`DryRun(ctx, r, opts)`**: Validates `opts.Dataset` and streams the bounded CSV input through `go-libs/csvimport.Parse` (UTF-8 BOM stripping, column alias resolution, row/byte/column limits, 1-based line tracking). Runs `RowValidator[T]` per row, collects typed `ValidRecords` and per-row `RowException` diagnostics without mutating live tables, and persists a `StatusDryRun` `Job` into `JobStore`.
2. **`Commit(ctx, jobID, records, commitFn, opts)`**: Acquires the per-job mutex to serialize concurrent transitions on `jobID`, loads the `Job`, validates `dry_run -> committed` (`ActionCommit`) via `NewLifecycleMachine` (`go-libs/fsm`), blocks on `ErrHasRowExceptions` when `job.ErrorCount > 0 && !opts.SkipInvalid`, enforces `len(records) > 0` (`ErrNoValidRows`), invokes `commitFn` to persist live rows and capture `CommittedIDs`, and saves `StatusCommitted` with UTC `CommittedAt`.
3. **`Rollback(ctx, jobID, reason, rollbackFn)`**: Acquires the per-job mutex, validates `committed -> rolled_back` (`ActionRollback`) via `NewLifecycleMachine`, invokes `rollbackFn` with cloned `CommittedIDs` and trimmed `reason`, and saves terminal `StatusRolledBack` with UTC `RolledBackAt` (leaving the job in `StatusCommitted` if `rollbackFn` fails so operators can retry).

---

## 11. Streaming ClamAV Malware Scanning (`avscan`)

1. **Dial & Cancel Binding (`openConn`)**: `ClamAVScanner` dials `clamd` over TCP (`host:port`) or a Unix domain socket (`unix:///path` or `/path`) with `WithDialTimeout`, applies the tighter of `WithIOTimeout` and `ctx.Deadline()` on the `net.Conn`, and registers `context.AfterFunc` to immediately set a past deadline and close the socket if `ctx` cancels mid-stream.
2. **Bounded Pooled `zINSTREAM` Framing (`streamInstream`)**: Writes `zINSTREAM\x00`, streams chunks using a `sync.Pool`-recycled `4 + chunkSize` buffer (4-byte big-endian `uint32` length header + payload), aborts immediately with overflow-safe `ErrMaxSizeExceeded` before sending any chunk that would exceed `WithMaxBytes`, and terminates with `0x00000000`.
3. **Early Verdict & Fail-Closed Enforcement**: When `clamd` aborts a stream early (write error), `Scan` inspects any queued daemon verdict before falling back to unavailability so early `FOUND` or `INSTREAM size limit exceeded` replies never fail open. Reads at most `MaxResponseBytes` (`4096`) up to `clamd`'s mandatory `\x00` NUL framing terminator (failing closed with `ErrScannerUnavailable` wrapping `io.ErrUnexpectedEOF` on premature `io.EOF` before `\x00`, and rejecting unexpected trailing bytes after `\x00` with `ErrInvalidResponse`), checks `ctx.Err()` before parsing, and maps `stream: OK` -> `Clean: true`, `stream: <sig> FOUND` -> `ErrInfected` (never failing open), `stream: ... size limit exceeded ... ERROR` -> `ErrMaxSizeExceeded` (never failing open), other `stream: <msg> ERROR` -> `ErrScannerUnavailable` (or clean only when `WithFailOpen(true)`), and malformed replies -> `ErrInvalidResponse`. `Ping` executes `zPING\x00` -> `PONG\x00` and always reports live daemon health regardless of `WithFailOpen`.

---

## 12. SSRF-Hardened OpenGraph & Link Metadata Previewing (`linkpreview`)

1. **URL Extraction & Target/Host Policy Validation**: Callers can extract the first valid `http`/`https` URL from free-form prose via single-pass `O(n)` `ExtractFirstURL` (stripping trailing sentence punctuation and unmatched closing brackets while preserving balanced parentheses such as Wikipedia URLs and rejecting out-of-range ports or backslashes). `HTTPFetcher.Fetch` validates the initial URL via `urlguard.Validate` (default `http`/`https`, overridable to HTTPS-only via `urlguard.WithAllowedSchemes("https")`) + scheme enforcement + single-label hostname rejection (blocking internal service names like `redis:6379` when private IPs are not explicitly enabled). Before dialing (and again on every HTTP redirect hop), `WithHostPolicy` and `WithSkipHosts` (case-insensitive exact/dot-delimited subdomain matching for domains and exact canonical unmapped IP matching) can short-circuit login-walled domains to a sanitized domain-only fallback `Preview` with zero outbound network calls. Every redirect hop is bounded by `WithMaxRedirects`, re-validated via `urlguard.SafeCheckRedirect` + `validateParsedURL` (no duplicate `urlguard.Validate`), checked against host policies, and stripped of `Authorization`, `Cookie`, and `Proxy-Authorization` headers.
2. **DNS-Rebinding-Safe Dial, Caching & State-Aware Head Read**: Both the default `http.Transport` and any `nil` or `*http.Transport` supplied via `WithHTTPClient` disable ambient proxies (`Proxy: nil`) and dial exclusively through `urlguard.SafeDialFunc` (wrapping the default `net.Dialer` or custom `WithDialFunc` so SSRF IP validation runs before dialing). Wrapping a `Fetcher` with `NewCachedFetcher` adds bounded LRU caching (`WithCacheMaxEntries`) with canonical cache keys (normalizing scheme/host case, trailing dots, default ports, and fragments) and key-size OOM caps, independent positive/negative TTLs (`WithPositiveTTL`/`WithNegativeTTL`), and context-cancelable singleflight coalescing. After confirming a `2xx` status and an allowed HTML/XHTML `Content-Type`, `readHeadBounded` streams at most `WithMaxBodyBytes` (`256 KiB` default) using a state-aware scanner that halts at real `</head>` / `<body>` tags while ignoring `</head>` inside comments, `<script>`, `<style>`, and `<title>` blocks.
3. **Pure-Stdlib Extraction, Text Sanitization & Extracted URL Re-Validation**: `extractHTMLMetadata` scans `<meta>`, `<title>`, and `<link>` tags in a single `O(n)` pass (supporting HTML5 whitespace in closing tags, capping extracted URL candidate lists at 16 entries, and stripping control chars and Unicode BiDi override/isolate runes), resolves OpenGraph -> Twitter Card -> HTML fallbacks with HTML entity unescaping and rune-safe truncation, and re-validates resolved `CanonicalURL`, `ImageURL`, and `FaviconURL` fields through `urlguard` (stripping `javascript:`, `data:`, `file:`, and internal SSRF targets cleanly). Persisted or client-supplied `Preview` structs can be idempotently sanitized via `SanitizePreview`.

## 13. SSRF-Hardened LGTM Stack Probing, Queries & Host Metrics (`lgtmclient`)

1. **Endpoint Validation & Hardened Transport (`New`)**: Every non-empty base URL in `Endpoints` (`Prometheus`, `Loki`, `Tempo`, `Alertmanager`, `Grafana`, `OTelCollector`, `Pyroscope`, `NodeExporter`) is validated via `go-libs/urlguard` (`http`/`https` only, blocking embedded credentials, base-URL queries/fragments, private/loopback/metadata IPs, and single-label hosts unless `WithAllowPrivateNetworks(true)` is explicitly enabled). The outbound `*http.Client` disables ambient proxies, clears legacy `Dial`/`DialTLS`/`DialTLSContext`, dials through `urlguard.SafeDialContext`, and blocks HTTP redirects (`WithMaxRedirects(0)`).
2. **Concurrent Singleflight-Cached Stack Probing (`ProbeStack`)**: Checks the short-TTL cache (`WithCacheTTL`, default `5s`), coalesces concurrent misses behind a single in-flight probe (allowing healthy waiters to recover if a leader cancels), probes all configured components concurrently on canonical readiness/health paths (`/-/ready`, `/ready`, `/api/health`, `/`) with bounded body draining (`<= 64 KiB`), and returns defensively cloned `StackHealth` snapshots.
3. **Bounded Queries & Portable Host Metrics (`QueryPrometheusInstant`, `QueryLokiLogs`, `ActiveAlerts`, `ReadHostStats`)**: All query endpoints enforce `WithMaxResponseBytes` (`2 MiB` default, `ErrResponseTooLarge`), filter `NaN`/`±Inf` values, normalize UTC timestamps, and redact raw URLs/credentials/upstream bodies from errors. `ReadHostStats` scrapes `NodeExporter` Prometheus text metrics first and falls back cleanly to kernel-confined `os.OpenRoot(procRoot)` reads of `meminfo`, `loadavg`, and `stat`.

## 14. MongoDB-Backed Multi-Replica Workers (`mongo` submodule)

1. **Lease Acquisition**: `LeaseStore.TryAcquire` rounds positive sub-millisecond TTLs up to whole milliseconds and acquires or reclaims `_id = job` atomically (using MongoDB server `$$NOW` / `$dateAdd` when `now` is zero and no test clock is injected); a live foreign lease collides on `_id` and returns `(false, nil)`. `Renew` extends only an unexpired lease owned by the caller using server `$$NOW` by default (`false` cancels the job context in `scheduler`).
2. **Outbox Relay Leasing, Burst Coalescing & Cancellation**: `OutboxStore.FetchPendingBatch` caps `limit` (`maxFetchLimit = 1000`), reclaims expired `PROCESSING` leases first via ESR partial index `{status: 1, locked_until: 1, created_at: 1}`, then claims oldest `PENDING` events via ESR partial index `{status: 1, created_at: 1, next_retry_at: 1}` using MongoDB server `$$NOW` / `$dateAdd` by default, and returns any already-leased prefix on mid-batch error so claimed events are never stranded. `MarkPublished`/`MarkFailed`/`Reschedule` fence against terminal statuses (`$nin: ["PUBLISHED", "DEAD_LETTER"]`) and `lease_token`. `Enqueue` with a `DedupeKey` upserts against the `PENDING` partial unique index with a context-aware bounded `E11000` retry loop, while `EnqueueCoalesceAppend` atomically appends burst values via `$push` + `$each` + `$slice: -maxItems` (optionally preserving `next_retry_at` via `KeepInitialSchedule`) with `GetCoalescedItems` decoding the retained slice for relay publishers. `CancelPendingByDedupeKey`, `CancelPendingBySubject`, and `CancelPendingByFilter` unconditionally `$and`-scope deletions to `status: "PENDING"` (marshaling caller filters once to `bson.Raw` and recursively validating every serialized document element, array element, `$comment` value, and BSON type against `$where`/`$function`/`$accumulator`/`$expr`/`$jsonSchema`/`$regex`, BSON regex/JavaScript types, empty keys, and empty logical clauses before passing the exact validated `bson.Raw` to `deleteMany`), and `OldestDuePendingAt` probes backlog lag via the dedicated `{status: 1, next_retry_at: 1}` partial index without in-memory sorting or scanning future-scheduled events.
3. **Audit Chain**: `AuditStore` depends strictly on the narrow `appendReader` seam (no update/delete), implements `audit.Store` and `audit.TailLoader` (`LastTail` returning `(Hash, CreatedAt, ID)` so `audit.NewRecorder` clamps skewed clocks), assigns a monotonic UUIDv7 `order_id` at append time (eliminating same-microsecond UUIDv4 sort reversals), refuses mutating `ID`/`CreatedAt` on pre-hashed events (`ErrInvalidHashedEvent`), protects against multi-replica forks via a partial unique `{tenant_id: 1, prev_hash: 1}` index on non-empty hashes, provides `AppendWithRetry` (with clock-skew-safe monotonic `order_id` clamping past `prevOrderID`, fail-closed `ErrTenantMismatch` enforcement, `MaxAuditAppendAttempts` cap, and context-aware jittered backoff retrying strictly on `(tenant_id, prev_hash)` `E11000` conflicts while failing fast on `_id` primary-key collisions, returning `ErrAuditConflictExhausted`), filters `hash > ""` in `LastHash`/`LastTail`, decodes envelopes with `json.NewDecoder` + `UseNumber()` for `int64 > 2^53` fidelity, and provides forward `ListByTenant`/`ListByTenantAfter` pagination for `audit.VerifyChainV2` plus reverse-chronological `ListFiltered` (`AuditFilter`, `order_id: -1`, `$lt` `BeforeOrderID` cursor returning `nextBeforeOrderID`, required `TenantID` returning `ErrEmptyTenantID`, default `50` / max `500` limit).
4. **Idempotency**: `IdempotencyStore` rejects blank keys (`ErrEmptyKey`), defaults to `DefaultLockTTL` (`30s`) and `DefaultResponseTTL` (`24h`) while rejecting negative TTLs (`ErrInvalidTTL`), uses server `$$NOW` / `$dateAdd` by default, encodes HTTP headers as `[]headerKV` (safe for `$`-prefixed RFC 9110 headers), and fences `Save` to `{_id, status: "IN_PROGRESS"}` (`ErrIdempotencyLockLost` on stale overwrite or deleted key).
5. **Revocations, Client Bootstrap & Driver Telemetry**: `RevocationStore` backs `go-libs/revocation.Checker` with fail-closed reads (`IsRevoked`/`SubjectRevokedAt` return `(true, err)` on errors), unique `(kind, id)` and `expires_at` (`expireAfterSeconds: 0`) TTL indexes, atomic aggregation-pipeline monotonic writes (preserving permanent entries via `$$REMOVE`, guarding `expires_at` BSON date type, preserving legacy-doc `revoked_at` millisecond fallbacks when `revoked_at_ns` is absent, never shortening active TTLs or downgrading `revoked_at`, and bounded 3-attempt context-aware `SERVER-14322` `E11000` retry), and read-time `$$NOW` expiry filtering. `Connect` configures MongoDB v2 clients without overwriting explicit URI pool/timeout parameters, redacts URI credentials on errors, enforces `MinPoolSize <= MaxPoolSize` unconditionally, bounds deadline-less startup `Ping` by `ConnectTimeout`, disconnects cleanly under a bounded `context.WithoutCancel` timeout on failed startup `Ping`, and wires seamlessly with `MetricsMonitor` (`CommandMonitor` + `PoolMonitor`) for nil-safe `RWMutex` command tracking, sanitized bounded per-command cumulative latency buckets, consistent `MetricsSnapshot` totals, `ConnectionPoolClosed` cleanup, and bounded CMAP pool gauges.

## 15. S3-Compatible Object Storage & Length-Bound Presigning (`storage/s3` submodule)

1. **Fail-Closed Client, Sanitized Metadata, `CacheControl` & Streaming/Spill Upload**: `NewClient` enables TLS (HTTPS) by default (`InsecureHTTP: false`), validates `Endpoint` strictly (`host[:port]` only), and recommends explicit `Region` (`"auto"` for R2). `Store.Put` / `PutWithOptions` validates keys, control/BiDi-free content types, and `CacheControl` (`ErrInvalidCacheControl`, falling back to `WithDefaultCacheControl`), rejects `x-amz-*`, `x-minio-*`, standard HTTP headers, reserved `sha256`, invalid tokens, and case-duplicates (`ErrInvalidMetadata`), fast-paths `io.ReadSeeker` inputs with zero heap buffering, spills non-seekable streams exceeding `4 MiB` transparently to an owner-only `0600` temp file with cleanup, never writes or trusts mutable `x-amz-meta-sha256` (surfacing only server-verified single-part `x-amz-checksum-sha256` on `Head`/`Get`), and never masks `NoSuchBucket`/`NoSuchUpload`/`NoSuchVersion` as `storage.ErrObjectNotFound`.
2. **Browser-Safe SigV4 Presigning, URL Rewriting & R2/Dev Helpers**: `PresignPutWithOptions` (and `PresignPutWithLength`) binds `Content-Type`, optional `Cache-Control`, and exact `Content-Length` in `X-Amz-SignedHeaders` (AWS S3, Cloudflare R2, MinIO), with `OmitContentLengthHeader: true` omitting the Fetch-forbidden `"Content-Length"` header from the returned `Headers` map for browser `fetch()` uploaders while preserving SigV4 length enforcement; `PresignPost` checks all five `minio.PostPolicy` constraint setters (`key`, `Content-Type`, expiration `1s..7d`, `[minBytes, maxBytes]` `content-length-range`; AWS S3/MinIO only — check `IsR2Endpoint` / `(*Store).SupportsPresignPost()` and use `PresignPutWithOptions`/`PresignPutWithLength` on Cloudflare R2); `PresignGetWithOptions` formats RFC 5987 `response-content-disposition` via `go-libs/httputil.FormatContentDisposition` and sanitizes `response-content-type` query overrides against ASCII/C1 control, Unicode BiDi, and `U+2028`/`U+2029` runes; `WithPresignURLRewriter` (and `ScopedConfig.PresignURLRewriter`) rewrites generated GET/PUT/POST URLs while preserving SigV4 query parameters (failing closed with `storage.ErrInvalidBaseURL` on malformed/unsafe URLs); `Ping` checks reachability and bucket existence (`ErrBucketNotFound`) and `EnsureBucket` idempotently creates missing dev/bootstrap buckets (treating concurrent `BucketAlreadyOwnedByYou` as success).
3. **Dual-Bucket Zero-RAM Promotion, Fast-Path Copy & Opt-In 1-RPC Delete**: `NewScopedStore` namespaces keys with optional `TenantPrefix` (automatically appending path-escaped `TenantPrefix` to `PublicBaseURL` so `PublicURL` matches stored S3 keys), validates `PublicCacheControl` / `PrivateCacheControl` upfront (defaulting unset `PrivateCacheControl` to `"private, no-store"`), supports `IdempotentDelete` and `PresignURLRewriter`, and exposes `MaxObjectBytes()`, `DefaultCacheControl()`, `storage.OptionCopier` (`CopyOptions = storage.CopyOptions`, unified `ErrInvalidCacheControl = storage.ErrInvalidCacheControl`), `CrossBucketCopier` (`CanCopyFrom`/`CopyFromStore`), and `storage.ScopedStore` presign forwarding over a shared S3 client so `ScopedStore.Promote` executes zero-RAM server-side `CopyObject` when `expectedSHA256 == ""` (skipping redundant `StatObject` RPCs when `ReplaceMetadata && ContentType != ""`, preserving `ContentType` and filtered safe user metadata while stripping forbidden HTTP/S3 header names like `content-disposition`/`content-encoding`/`x-amz-*` in `extractMetadata`/`populateReplacedCopyDest`, never inheriting source `Cache-Control` across stores; 5 GiB single-object S3 cap) while streaming and hashing payload bytes whenever `expectedSHA256 != ""` (blocking spoofed `x-amz-meta-sha256` presigned PUTs and applying destination `CacheControl` cleanly on fallback). `Delete` performs 2 RTTs (`StatObject` + `RemoveObject`) by default for `storage.ErrObjectNotFound` parity, or 1 RTT (`RemoveObject` only, suppressing `NoSuchKey`/404 while propagating `NoSuchBucket`/403/5xx/network errors) when `WithIdempotentDelete(true)` is enabled.
