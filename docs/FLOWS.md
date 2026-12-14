# End-to-End Execution Flows — `go-app-kit` (`v0.10.0`)

> **Step 3 of the Mandatory Grounding Order** (`AGENTS.md` -> `docs/ARCHITECTURE.md` -> **`docs/FLOWS.md`** -> `skills/*/SKILL.md` -> `docs/CODEGRAPH.md` -> targeted source reads only for verification).

This document traces the runtime flows across all 9 packages in `github.com/abeta-dev/go-app-kit` (`v0.10.0`, Go `1.26.0`) so agents understand concurrency, fencing, atomicity, and failure paths before reading source files.

---

## 1. Transactional Outbox & Lease-Fenced Relay (`outbox`)

```mermaid
sequenceDiagram
    participant Svc as Domain Service
    participant PG as PostgreSQL (outbox_events)
    participant Relay as outbox.Relay
    participant Bus as Message Broker (Publisher)

    Svc->>PG: BEGIN Tx -> INSERT business row + PGStore.Insert(tx, event) -> COMMIT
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

- **Fencing guarantee**: If a worker stalls past `lease_expires_at` and a second worker reclaims the row with a new `lease_token`, the stale worker's `MarkPublished`/`MarkFailed` returns `ErrLeaseExpired` and cannot corrupt state.

---

## 2. HTML-to-PDF Rendering Flows (`pdf`)

### Path A: `ChromiumRenderer` (Rich CSS / `@page` Invoices)
1. Acquire bounded concurrency semaphore slot (respecting `ctx` cancellation).
2. Resolve Chrome/Chromium binary via configured path or `FindChromiumBinary()`.
3. Start an **ephemeral `127.0.0.1:0` loopback HTTP server** serving the rendered HTML string with a random single-use path token (SSRF isolation: avoids `file://` local disk reads and blocks untrusted relative file access).
4. Execute headless Chromium with `--print-to-pdf=<tmpfile>` pointing at the loopback URL under `ctx` timeout.
5. Read the generated PDF bytes into `*bytes.Buffer`, clean up the temp file, shut down the loopback server, and release the semaphore.

### Path B: `PureGoRenderer` (Zero External Binaries / Air-Gapped / Desktop)
1. Parse sanitized HTML block/heading/table structure into layout blocks in pure Go (`0` external processes).
2. Emit deterministic PDF 1.4 object streams, xref table, and trailer directly into `*bytes.Buffer`.

---

## 3. Atomic Local Object Storage & HMAC Presigned URLs (`storage`)

### `LocalStore.Put(ctx, key, r, meta)`
1. `ValidateKey(key)` rejects empty keys, `..`, leading/trailing `/`, backslashes, and null bytes.
2. Enforces optional max-object-size guard via `io.LimitReader`.
3. Creates parent directories (`0700`) and writes payload to a sibling temp file (`0600`) while computing the streaming SHA-256 digest.
4. Calls `fsync` on temp file, closes, and atomically swaps into place with `os.Rename`.
5. Atomically writes companion `.meta` JSON sidecar (content type, size, checksum, custom metadata) via the same temp+`0600`+rename sequence.

### Dual-Scope Isolation & Staged Promotion (`ScopedStore`)
1. `NewScopedStore(publicStore, privateStore, opts...)` enforces non-overlapping prefix routing (`public/` -> `publicStore`, `private/` -> `privateStore`), rejecting unscoped keys and private `PublicURL` lookups with `ErrScopeViolation`.
2. `ScopedStore.Promote(ctx, srcKey, dstKey, expectedSHA256)` validates both keys/scopes, streams staged bytes from `srcStore`, verifies the computed SHA-256 hex digest in constant time (`ErrChecksumMismatch` on mismatch), writes verified bytes to `dstStore`, and deletes `srcKey`.

### Presigned URL Flow (`PresignGet`, `PresignPut`, `PresignGetWithOptions`, `VerifyPresignedURL`)
1. `PresignGet` / `PresignPut` signs `(method, key, contentType, expiresUnix)` using constant-time HMAC-SHA256 and returns a signed `PresignedURL`.
2. `PresignGetWithOptions(baseURL, key, expiry, secret, opts)` sanitizes `Content-Disposition` filenames (stripping CRLF, quotes, semicolons, and traversal paths) and binds `response-content-disposition` and `response-content-type` inside the canonical HMAC-SHA256 signature.
3. Inbound HTTP endpoints verify via `storage.VerifyPresignedURL` (or `(*LocalStore).VerifyPresignedURL` / `(*MemoryStore).VerifyPresignedURL`), rejecting tampered headers, CRLF injection, expired timestamps, and duplicate signed query parameters (HPP).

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
- **Graceful shutdown**: Canceling `ctx` passed to `Scheduler.Start(ctx)` stops new ticks and waits for all in-flight jobs to drain before returning.

---

## 5. Multi-Channel Notifications (`notifications`)

1. `Broker.RegisterSender(sender)` binds channel implementations (`Email`, `Brevo`, `Resend`, `WhatsApp`, `SMS`, `Slack`, `Webhook`).
2. `Broker.Send(ctx, msg)` dispatches synchronously to the registered channel sender.
3. `Broker.SendAsync(ctx, msg)` submits work to a bounded internal workerpool; `Broker.Close()` drains queued notifications cleanly.
4. `NewResendSender(cfg)` posts pure-stdlib JSON requests to `POST /emails` with Bearer auth, optional HTML (`HTMLBody` or `Metadata["html"]`), `reply_to`, `Idempotency-Key` header, attachments, and bounded API-key-redacted error snippets.
5. `NewQuietHours(start, end, defaultTZ)` evaluates recipient-local quiet windows (`IsQuiet`, `NextAllowedTime`) across daytime or overnight wrap-around ranges, deferring non-urgent alerts to the exact UTC instant when quiet hours end (falling back cleanly to `DefaultTimezone`, then `time.UTC`).
6. Outbound webhooks sign `timestamp.payload` with HMAC-SHA256; receivers verify via `WebhookVerifier.Verify` (constant-time signature + configurable replay window).
7. `EvaluateCascade(now, window, urgent, policy)` checks the 24-hour customer-service window to prioritize free WhatsApp session / in-app / email delivery and only falls back to paid `ChannelWhatsAppTemplate` or `ChannelDLTSMS` when policy allows urgent paid delivery.

---

## 6. Hash-Chained Compliance Audit Trail (`audit`)

1. Domain service constructs `audit.NewEvent(actor, action, entityType, entityID)`.
2. `ComputeDiff(beforeJSON, afterJSON)` generates a structured field-level change map.
3. `ComputeHash(prevHash, event)` links the entry into a tamper-evident SHA-256 chain.
4. `PGRecorder.Record(ctx, event)` (or `RecordAsync`) inserts into the monthly range-partitioned `audit_logs` table protected by PostgreSQL's append-only trigger (`001_audit_logs.sql`).

---

## 7. Constant-Memory Streaming Compressed CSV Export (`export`)

1. `StreamHTTPCompressed[T]` inspects `Accept-Encoding` via `NegotiateEncoding` (RFC 9110 q-values: `br` -> `gzip` -> identity) and borrows a pooled encoder writer.
2. Sanitizes `Content-Disposition` filename and optionally emits UTF-8 BOM for Excel compatibility.
3. `CSVStreamer[T]` reads rows lazily from the caller's iterator/cursor, escapes spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`), flushes in constant-memory batches, and returns encoder buffers to pools on close.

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
