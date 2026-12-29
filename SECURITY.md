# Security Policy

## Supported Versions

`go-app-kit` provides security updates for the current minor release series:

| Version Series | Security Updates        | Status                                    |
| -------------- | ----------------------- | ----------------------------------------- |
| 0.29.x         | :white_check_mark: Yes  | **Active / Current** (currently v0.29.0)  |
| 0.28.x         | :white_check_mark: Yes  | Maintenance                               |
| < 0.28.0       | :x: No                  | End-of-Life                               |

---

## Reporting a Vulnerability

The maintainers of `go-app-kit` take security, data integrity, and compliance seriously. If you discover a potential vulnerability, **please do not open a public GitHub issue**. Publicly disclosing a vulnerability could put downstream enterprise consumers and production workloads at risk.

Instead, report vulnerabilities through one of the following confidential channels:

### 1. GitHub Private Vulnerability Reporting (Preferred)
Submit a confidential advisory directly via GitHub:
- Navigate to the **Security** tab of `github.com/abeta-dev/go-app-kit`.
- Click **"Report a vulnerability"** to open a private advisory draft.
- Include a description, affected package(s), minimal reproduction or proof-of-concept (PoC), and potential impact.

### 2. Direct Security Contact
If you cannot use GitHub Security Advisories, email the maintainer directly:
- **Email**: [security@abeta.dev](mailto:security@abeta.dev)
- **Subject**: `[SECURITY] go-app-kit Vulnerability Report: <Package Name>`
- Please include full reproduction steps and environment details.

---

## Response SLA

As a focused engineering team, we commit to the following response timeline:

- **Initial Acknowledgement**: Within **48 hours** of report receipt.
- **Assessment & Triage**: Within **5 business days**, confirming severity and scope.
- **Fix & Patch Release**: Targeted within **14 business days** depending on complexity.
- **Coordinated Disclosure**: Coordinated with the reporter via a GitHub Security Advisory and published alongside a patch release.

---

## Security Model for Sensitive Surfaces

`go-app-kit` provides enterprise accelerator primitives that interact directly with databases, file rendering engines, network dispatchers, and statutory compliance data. Maintainers and contributors must uphold the following security invariants:

### 1. Database DDL & Partitioning (`audit`, `notifications`, `outbox`)
- **Safe Migrations & Partitioning**: The audit log schema (`audit/ddl/001_audit_logs.sql`) uses PostgreSQL declarative range partitioning (`PARTITION BY RANGE (created_at)`). A catch-all default partition (`audit_logs_default`) is mandatory to guarantee fail-safe, unblocked ingestion even before date-specific partitions are provisioned. Push device persistence (`notifications/ddl/001_push_devices.sql` + `notifications/pgstore`) enforces `UNIQUE (tenant_id, device_id)` atomic ownership rebinding (updating or clearing `consent_version`) and ships with an RLS-ready tenant-isolation policy template.
- **Append-Only Enforcement & Tamper-Evident Hash Chaining**: Database triggers (`prevent_audit_log_modification`) prohibit `UPDATE` and `DELETE` operations on audit tables for application roles (`app_user`, `PUBLIC`). In addition, `audit.ComputeHashV2` / `audit.VerifyChainV2` (length-prefixed canonical framing over `TenantID`, `Actor`, `BeforeState`, `AfterState`, `Diff`, `Metadata`, and `PrevHash`), keyed HMAC-SHA256 `audit.HashVersionV3`, required by default (`audit.NewRecorder` fails with `audit.ErrHashKeyRequired` unless `audit.WithHashKey` or an explicit `audit.WithHashVersion` is passed; `audit.WithHashKey`, `audit.HashKey` with eager secret cloning, constant-time all-zero rejection, and redacted `String`/`GoString`/`LogValue`/`json:"-"`, `audit.ComputeHashV3`, `audit.VerifyChainV3`, and `audit.VerifyChainAcrossEpochsWithKeys` for multi-key rotation), and legacy `audit.ComputeHash` / `audit.VerifyChain` (with `audit.ResolveEventHashes`) validate chronological chains and paginated slices using constant-time byte comparisons (`subtle.ConstantTimeCompare`), while `audit.NewRecorder` and `audit/pgstore` serialize writes, load cold tail hashes, and never advance in-memory `lastHash` before persistence succeeds. Keyed `HashVersionV3` mismatches omit `ChainVerification.ExpectedHash` to prevent a chosen-message HMAC signing oracle, zero-key v3 verification fails closed upfront (`ErrMissingHashKey`, `FailedIndex == -1`), and callers scanning mixed `v2 -> v3` chains (`initialVersion == 0`) must assert `res.FinalVersion == audit.HashVersionV3` plus an external tail anchor to defeat v3-to-v2 suffix downgrades or truncation.
- **Row-Level Lease Fencing & Overflow-Safe Backoff**: The transactional outbox engine (`outbox/store.go`, `outbox/relay.go`) coordinates concurrent workers using `SELECT ... FOR UPDATE SKIP LOCKED`. State transitions (`MarkPublished`, `MarkFailed`) enforce atomic row-level lease token fencing (`lease_token UUID`), rejecting stale or pre-empted workers with `ErrLeaseExpired` to eliminate double-publishing race conditions. `BackoffWithJitter` caps bit-shifts (`attempt > 30`) and `int64` multiplication against overflow.
- **Table Identifier Sanitization**: To guard against SQL injection in dynamic table configurations, `WithTableName` strictly validates all table and schema names against the identifier regular expression `^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$` prior to query interpolation.

### 2. PDF Document Generation (`pdf`)
- **HTML Sanitization**: Template inputs compiled via `pdf.GenerateFromTemplate` and `pdf.CompileHTML` must be properly escaped to prevent HTML injection.
- **Local File Access Protection (SSRF / Arbitrary File Read)**:
  `EnableLocalFileAccess` is strictly **disabled by default (`false`)** in `pdf.Options` and honored by the default `ChromiumRenderer` (HTML is served over an ephemeral loopback origin instead of `file://`). This prevents Server-Side Request Forgery (SSRF) and arbitrary local file inclusion (such as `<iframe src="file:///etc/passwd">` or exfiltration of local container credentials). Applications must never enable local file access unless all referenced resources are locally bounded, trusted, and verified.
- **Pure-Go PDF DoS & Parsing Bounds (`PureGoRenderer`)**: `NewPureGoRenderer` strips ignored HTML sections (`<!-- -->`, `<style>`, `<script>`, `<head>`) in a linear `O(N)` tag-boundary pass (preserving `<header>`), rejects non-finite (`NaN`/`Inf`) typography options, escapes all PDF string delimiters (`\`, `(`, `)`) over printable ASCII, and enforces default 10 MiB input and 1000-page safety bounds (`ErrPureGoLimitExceeded`).

### 3. Notifications & Webhooks (`notifications`)
- **Mandatory HMAC-SHA256 & Standard Webhooks / Svix Verification**: All outgoing webhooks are signed using HMAC-SHA256 (`X-Signature-SHA256`). Custom headers are validated against control-character injection and applied prior to signature headers so signed headers cannot be clobbered. Receivers verify custom signatures using `notifications.VerifyWebhook` / `notifications.NewWebhookVerifier` and Standard Webhooks / Svix payloads (`whsec_<base64>` secrets, `webhook-*`/`svix-*` headers, space-delimited `v1,<base64>` rotation lists) using `notifications.VerifyStandardWebhook` / `notifications.NewStandardWebhookVerifier` with constant-time cryptographic comparisons and replay-window enforcement.
- **Strict Timestamp Freshness (Anti-Replay Window)**: Webhook payloads must bind the dispatch timestamp (`X-Webhook-Timestamp`, `t=<ts>,v1=<sig>`, or `webhook-timestamp`/`svix-timestamp`). Verifiers strictly enforce a configurable freshness window (`DefaultWebhookTolerance = 5 minutes`) to reject expired or replayed requests.
- **Credential Redaction, PII-Free Provider Errors, Origin Validation & No-Redirect Clients**: `NewResendSender`, `NewBrevoSender`, `NewWhatsAppSender`, `NewSMSSender`, `NewSlackSender`, and `NewWebhookSender` validate strict HTTP/HTTPS endpoints (blocking non-HTTP schemes, userinfo, fragments, and control characters), reject ASCII control characters in API keys/tokens and path-traversal segments in WhatsApp `PhoneNumberID`, disable automatic redirects on default `http.Client` instances (`http.ErrUseLastResponse`) with strict `2xx`-only status checks, redact secrets (and `ResendSender` returns structured `*ProviderError` without leaking raw HTTP response bodies or recipient PII into error strings), and cap response reads (`io.LimitReader`).
- **Transactional Email HTML Escaping & Recipient/Template Hardening**: `NewBrevoSender` normalizes CRLF and escapes plain-text fallback content with `html.EscapeString` prior to converting newlines into `<br/>`, strips control characters from email fields, WhatsApp strictly validates template JSON arrays (`ErrInvalidTemplateParams`) and E.164 phone digits (`7..15` digits, returning `ErrEmptyRecipients` on blank-only lists), and `Broker.SendAsync` deep-clones messages before enqueueing to prevent caller-mutation data races.
- **Web Push & FCM SSRF, Encryption & Click-Path Hardening (`WebPushSender`, `FCMSender`, `PushDispatcher`)**: `ValidateWebPushEndpoint` combines `go-libs/urlguard.Validate` (blocking loopback, RFC 1918 private networks, link-local/cloud metadata, and non-HTTPS schemes) with an explicit push-service host allowlist (`DefaultWebPushAllowedHosts`), while `NewWebPushSender` binds `urlguard.SafeDialContext` and disables HTTP redirects (`http.ErrUseLastResponse`). `ValidateWebPushSubscription` and `ValidatePushDevice` enforce non-empty HTTP/HTTPS endpoint URLs (without control characters or embedded credentials), 16-byte base64url auth secrets, and real NIST P-256 curve validation via `crypto/ecdh.P256().NewPublicKey` at registration time (`MemoryPushDeviceStore.UpsertDevice`, `notifications/pgstore.Store.UpsertDevice`) and delivery time (`WebPushSender.SendToSubscription`), rejecting 65-zero-byte and off-curve points fail-closed with `ErrInvalidPushSubscription`. Payloads are encrypted end-to-end with pure-stdlib RFC 8291 `aes128gcm` (ECDH P-256 + HKDF SHA-256 + AES-128-GCM) signed via RFC 8292 ES256 VAPID JWTs, capped at `MaxPushPayloadBytes` (`4096`), and `ValidateClickPath` rejects absolute URLs, protocol-relative (`//`), backslash, and control-character click paths to block open redirects. `NewServiceAccountTokenProvider` signs RS256 OAuth2 assertions using Go stdlib without exposing bearer tokens or private keys in error snippets, and `PushDispatcher` automatically revokes dead tokens on HTTP `404`/`410` or FCM `UNREGISTERED` (`ErrDeviceUnregistered`).

### 4. Object Storage & Presigned URLs (`storage`)
- **Dual-Scope Public/Private Isolation (`ScopedStore`)**: `NewScopedStore` enforces strict non-overlapping key prefix routing (`public/` vs. `private/`), rejecting unscoped keys and preventing `PublicURL` from ever exposing private object keys (`ErrScopeViolation`).
- **Bounded Checksum-Verified Staged Promotion (`Promote`) & Header Hygiene (`ErrInvalidCacheControl`)**: `ScopedStore.Promote` validates source and destination keys, checks `MaxObjectBytes` via `Head` before zero-RAM same-store (`Copier`) or cross-bucket (`CrossBucketCopier`) server-side copies (falling back to a bounded `io.LimitReader` capped to the destination store's maximum object size with `ErrObjectTooLarge`), verifies the computed SHA-256 digest in constant time (`hmac.Equal`) against non-empty `expectedSHA256` (failing closed on whitespace-only digests with `ErrChecksumMismatch`), rejects control/BiDi characters in `CacheControl` (`ErrInvalidCacheControl`), and only removes the staged source after durable destination writes succeed.
- **Attachment-Safe Presigned Downloads & HMAC Canonicalization Hardening (`ValidateKey`, `PresignGetWithOptions`, `VerifyPresignedURL`, `ErrInvalidSignature`)**: `ValidateKey` blocks traversal segments, backslashes, ASCII control characters (including null bytes and `\r\n`), and `?`/`#` delimiters so canonical HMAC signing inputs cannot be smuggled across fields; `PresignGetWithOptions` strips control characters, Unicode bidi overrides, quotes, semicolons, and path-traversal segments from `Content-Disposition` filenames, percent-encodes key segments, signs `response-content-disposition` and `response-content-type` inside the canonical HMAC-SHA256 digest, and `VerifyPresignedURL` returns `ErrInvalidSignature` on tampered signatures, malformed query strings, control characters, or duplicate signed query parameters (HPP).

### 5. Data Export (`export`)
- **CSV Formula Injection Mitigation (CWE-1236)**: `export.CSVStreamer`, `export.RenderCSVBytes`, and `export.SanitizeCSVRow` enable formula sanitization by default (`WithFormulaSanitization(true)`).
- **Trigger Character Escaping**: `export.SanitizeCSVCell` prefixes dangerous leading characters (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, `|`, `%`) with a single quote (`'`), preventing spreadsheet applications (Microsoft Excel, LibreOffice Calc, Google Sheets) from executing arbitrary DDE formulas or macro payloads.
- **Control-Character, Unicode Format & Non-Decimal Evasion Immunity**: The sanitizer strips all leading ASCII/Unicode control characters, Unicode whitespace, and all Unicode format (`unicode.Cf`) characters (including NBSP `\u00a0`, zero-width chars `\u200b`–`\u200d`/`\u2060`, soft hyphen `\u00ad`, BiDi marks, BOM `\ufeff`, and `\u3000`) before evaluating formula triggers. Non-decimal numeric literals accepted by `strconv.ParseFloat` (`+Inf`, `-Inf`, `+NaN`, `-NaN`, `+1_000`, `+0x1p2`) and numbers prefixed by control characters are escaped; only strict finite negative decimals (`^-?\d+(?:\.\d+)?$`) without leading control characters are preserved unescaped.
- **HTTP Header & Filename Sanitization (`StreamHTTP`)**: `export.StreamHTTP` and `export.StreamHTTPCompressed` strip semicolons (`;`), single/double quotes (`'`, `"`), path-traversal separators (`/`, `\`, whitespace-padded `..`/`.`), ASCII/Unicode C1 control characters, and Unicode format/BiDi override characters (`unicode.Cf`) from `Content-Disposition` filenames and set `X-Content-Type-Options: nosniff`.

### 6. Malware Scanning & SSRF-Hardened Link Previews (`avscan`, `linkpreview`)
- **Fail-Closed Antivirus Scanning (`avscan`)**: `NewClamAVScanner` defaults to **fail-closed (`WithFailOpen(false)`)**, enforces strict `WithMaxBytes` stream limits before transmitting excess chunks over `zINSTREAM`, bounds daemon replies to `MaxResponseBytes` (`4096`), requires `clamd`'s `\x00` NUL framing terminator before `io.EOF` (failing closed with `ErrScannerUnavailable` on truncated or premature-EOF replies), and cancels in-flight sockets immediately via `context.AfterFunc`. Even with `WithFailOpen(true)` enabled, detected signatures (`ErrInfected`), oversized payloads (`ErrMaxSizeExceeded`), malformed replies (`ErrInvalidResponse`), and caller cancellations (`ctx.Err()`) never fail open.
- **SSRF & XSS-Hardened Link Previews (`linkpreview`)**: `NewFetcher` enforces `go-libs/urlguard.Validate`, `urlguard.SafeDialContext` (DNS-rebinding defense with ambient HTTP proxies disabled), `urlguard.SafeCheckRedirect`, and single-label hostname rejection across initial requests and every redirect hop, strips `Authorization`, `Cookie`, and `Proxy-Authorization` headers on redirect, caps response reads at `WithMaxBodyBytes` (`256 KiB` default, stopping immediately at `</head>`), and re-validates resolved `CanonicalURL`, `ImageURL`, and `FaviconURL` fields (`http`/`https` only, stripping `javascript:`, `data:`, `file:`, and internal targets).

### 7. Companion Indian Localized Fintech (`github.com/abeta-dev/go-fintech-india`)
- **Algorithmic Integrity (Zero External Dependencies)**: Statutory Indian financial and identity algorithms in companion module `github.com/abeta-dev/go-fintech-india` run completely in-memory with zero third-party dependencies:
  - **Aadhaar**: Validated using the UIDAI-mandated Verhoeff Dihedral ($D_5$) permutation algorithm (`ValidateAadhaar`) and masked by default (`MaskAadhaar` -> `XXXX-XXXX-1234`).
  - **GSTIN**: Validated using the official 15-character Goods and Services Tax format and statutory Mod-36 check digit calculation (`ValidateGSTIN`, `CalculateGSTINCheckDigit`) across 38 state/UT alphanumeric codes.
  - **PAN**: Validated using strict alphanumeric pattern matching (`^[A-Z]{5}[0-9]{4}[A-Z]$`) and statutory 4th-character legal entity mapping (Company, Individual, LLP, HUF, Trust, Government Agency).
  - **Integer Paise Arithmetic**: `Money` stores monetary values as 64-bit integer paise (`int64`), preventing IEEE 754 floating-point rounding errors across GST split calculations, invoices, and ledgers.

### 8. Secret Scanning & Supply-Chain Verification (`scripts/check_secrets.sh`)
- **Automated Secret Gate**: `./scripts/check_secrets.sh` runs TruffleHog (`trufflehog git file://. --only-verified --fail`) alongside deterministic high-confidence credential regex scanning across all git-tracked files, enforced in `./scripts/check_version.sh` and CI (`test` and `docs-match-tree`).
- **Vulnerability & SBOM Gate**: CI runs `govulncheck ./...` and generates a CycloneDX 1.5 SBOM (`bom.json`) on every code change.
