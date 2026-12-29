# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- consent: `HMACIP` now returns `""` for a key shorter than `MinHMACIPKeyBytes` (32 bytes) instead of hashing with a key short enough to brute-force alongside the IPv4 space, and for an all-zero key (an uninitialised buffer is a publicly known key), checked in constant time like `audit.HashKey.Validate`.
- consent: New `IsPurposeAllowedUnderNotice` denies consent that was granted under an older notice version. `IsPurposeAllowed` is unchanged and its godoc now says it ignores notice versions.

### Fixed
- outbox: `ddl/002_outbox_concurrency_index.sql` adds `next_retry_at` as nullable, backfills it from `scheduled_at`, then sets the default and `NOT NULL`. Before, the column was added with `DEFAULT NOW()`, so the backfill matched nothing and every scheduled row became due at once. Databases that already ran 002 are unaffected.
- outbox/pgstore: New `PrunePublished(ctx, retention, limit)` deletes published rows older than the retention in batches (`ErrInvalidRetention` for a non-positive retention). Its query is built once in `NewStore` like the others. New idempotent `ddl/004_outbox_published_prune_index.sql` adds the partial index `idx_outbox_published_prune ON outbox_events (published_at) WHERE status = 'PUBLISHED'` so each batch reads the index instead of scanning every published row.

### Documentation
- privacy: The README, package doc, `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `llms.txt`, `docs/{FLOWS,VERSIONING,index.html,llms.txt}`, `skills/go-app-kit{,-privacy}/SKILL.md` and `.github/` manifests no longer call the export a DPDP portability feature; they describe it as GDPR Article 20 portability and a DPDP Act 2023 section 11 access summary, with erasure under section 12.
- docs: `docs/CODEGRAPH.md` recounted from the AST (`consent` `29`, `outbox/pgstore` `18`, `1019` total) with corrected `consent` and `outbox/pgstore` coordinates; `MinHMACIPKeyBytes`, `IsPurposeAllowedUnderNotice`, `PrunePublished` and `ErrInvalidRetention` added to `AGENTS.md`, `llms.txt`, `docs/{index.html,llms.txt}` and the outbox and consent skills; the `outbox/README.md` copy of `002` now matches the nullable-first backfill.


## [0.28.0] - 2026-12-28

### Security
- audit: Added an opt-in keyed hash chain, `HashVersionV3`, so someone who can write to the audit table but does not hold the key can no longer rewrite rows and recompute valid hashes. `audit.WithHashKey(audit.HashKey{ID, Secret})` eagerly clones `Secret` (and clones again per recorder), rejects short (`< MinHashKeySize`) or all-zero secrets in constant time, redacts `HashKey` across `fmt`, `slog`, and `encoding/json` (`json:"-"`), and makes `audit.NewRecorder` (and `audit/pgstore.NewRecorder`) chain events with HMAC-SHA256 over the same envelope as v2 while recording the key ID in `Metadata["hash_key_id"]`; the secret is never stored. Keyed `HashVersionV3` digest mismatches omit `ChainVerification.ExpectedHash` to prevent a chosen-message HMAC signing oracle, zero-key v3 verification fails closed upfront (`ErrMissingHashKey`, `FailedIndex == -1`), and mixed `v2 -> v3` scans (`initialVersion == 0`) document asserting `res.FinalVersion == HashVersionV3` plus an external tail anchor against suffix downgrade or truncation. Existing v1 and v2 chains are unchanged and keep verifying; the default is still v2.

### Added
- audit: Added `HashVersionV3`, `HashKey` (with `Validate`, `String`, `GoString`, `LogValue`), `WithHashKey`, `ComputeHashV3`, `VerifyChainV3`, `VerifyChainAcrossEpochsWithKeys`, `MetadataHashKeyIDKey`, `MinHashKeySize`, `ErrMissingHashKey`, `ErrInvalidHashKey` and `ErrUnknownHashKey`. `VerifyChainAcrossEpochsWithKeys` accepts several keys for rotation, fails closed with `ErrMissingHashKey` when `initialVersion == HashVersionV3` with no keys, and rejects v1 or v2 events after a v3 event (`ErrHashVersionDowngrade`); unkeyed verifiers fail v3 events (and `initialVersion == HashVersionV3`) with `ErrMissingHashKey`.

### Changed
- dependencies: Upgraded root `go.mod` dependencies (`github.com/abeta-dev/go-libs` `v0.21.0` -> `v0.24.0`, `github.com/abeta-dev/go-fintech-india` `v0.16.0` -> `v0.17.0`, `github.com/jackc/pgx/v5` `v5.13.0` -> `v5.14.0`) and submodule `mongo/go.mod` + `storage/s3/go.mod` (`github.com/abeta-dev/go-libs` `v0.21.0` -> `v0.24.0`), updated submodule root dependency pins in `mongo/go.mod` and `storage/s3/go.mod` from `github.com/abeta-dev/go-app-kit v0.26.0` to `v0.27.0` with zero `replace` directives, and synchronized companion version references across `scripts/check_version.sh`, `AGENTS.md`, `README.md`, `docs/{ARCHITECTURE,VERSIONING,index.html,llms.txt}`, `llms.txt`, and `.github/`.
- ci: Pinned `Abeta-dev/abeta-aidlc` reusable workflows and `harness_ref` in `.github/workflows/ai-pr-review.yml` and `.github/workflows/aidlc-gates.yml` to `e5275ff777f550369bcbf28e985b96800914688e` (`# v0.6.10`), and bumped `golangci/golangci-lint-action` in `.github/workflows/ci.yml` to `7ea8a6a1a5d2fe712d3dd4b2c555144a110eb5b6` (`# v10.0.0`).

### Documentation
- docs: Verified AST-exact `docs/CODEGRAPH.md` (`1015` exported root AST symbols across 20 root packages / 15 Depth-0 leaves + 4 adapter/contract subpackages; `audit` `77`, `mongo` `190`, `storage/s3` `64`), updated `README.md`, `audit/README.md`, `AGENTS.md`, `SECURITY.md` (`0.28.x` Active / Current, `v0.28.0`), `docs/{ARCHITECTURE,FLOWS,VERSIONING,index.html,llms.txt}`, `llms.txt`, `.github/` governance manifests, and `skills/go-app-kit{,-audit}/SKILL.md` to `v0.28.0` (`go-libs v0.24.0`, `go-fintech-india v0.17.0`).

## [0.27.0] - 2026-12-28

### Security
- pdf: The Chromium and wkhtmltopdf renderers no longer fetch remote resources or run JavaScript from the HTML they render by default. Every request goes through a package-owned loopback proxy that refuses anything but the page itself (Chromium also gets `--proxy-bypass-list=<-loopback>`, so IP literals such as `169.254.169.254` and other loopback ports are refused), Chromium pages carry a `Content-Security-Policy` that only allows inline styles and `data:` URIs, and scripts are disabled (`--blink-settings=scriptEnabled=false`, `--disable-javascript`). Previously HTML such as `<iframe src="http://169.254.169.254/...">` was fetched and printed into the PDF. Remote images, stylesheets and fonts no longer load unless you opt in.

### Added
- expirywatch: Added per-item warning window overrides (`Item.WarnWindow`, `EvaluatedItem.EffectiveWarnWindow`), category-grouped evaluation (`EvaluateByCategory`, `DefaultCategory`), and windowed expiring-item filtering (`UpcomingWithin`).
- pdf: Added `Options.EnableNetworkAccess` / `WithNetworkAccess` and `Options.EnableJavaScript` / `WithJavaScript` to opt back in for trusted HTML.
- avscan: Added `Result.FailedOpen`, set when `WithFailOpen(true)` lets content through without a scan (daemon unreachable or internal daemon error), so callers can log, quarantine or rescan those files instead of treating `Clean: true` as a verified result. A real clean scan leaves it false.
- consent: Added `HMACIP(ip, key)` (HMAC-SHA256 with a secret key) for receipt IP digests.

### Deprecated
- consent: `HashIP` is deprecated (remove in >= v0.29.0) in favour of `HMACIP`: a salted SHA-256 of an IPv4 address can be reversed by trying all ~4 billion addresses once the salt is known, which is easy if it is stored next to the receipts.

### Fixed
- notifications: The FCM service-account token exchange now returns an error when signing the JWT assertion fails (previously ignored, which sent an unsigned assertion and surfaced as a confusing OAuth error from Google) or when the token request cannot be built (previously a nil request caused a panic).
- scheduler: Lease takeover in multi-node stores is now judged by the store's own clock. Added the optional `ServerClockLeaseStore` capability; when a store reports `UsesServerClock()`, `Scheduler` passes a zero `now` to `TryAcquire`. Previously the scheduler always passed the calling node's clock, so a node running ahead saw a live lease as expired, took it over and ran the job twice.
- mongo: `LeaseStore` implements `UsesServerClock()` (true unless `WithLeaseClock` is set), so the scheduler's lease acquisition now uses MongoDB server time (`$$NOW`) like `Renew` already did.

### Changed
- dependencies: Updated submodule root dependency pins in `mongo/go.mod` and `storage/s3/go.mod` from `github.com/abeta-dev/go-app-kit v0.25.0` to `v0.26.0` with zero `replace` directives.

### Documentation
- docs: Verified AST-exact `docs/CODEGRAPH.md` (`1000` exported root AST symbols across 20 root packages / 15 Depth-0 leaves + 4 adapter/contract subpackages; `expirywatch` `13`, `pdf` `54`, `consent` `27`, `scheduler` `44`, `mongo` `190`, `storage/s3` `64`), updated `README.md`, `expirywatch/README.md`, `AGENTS.md`, `SECURITY.md` (`0.27.x` Active / Current, `v0.27.0`), `docs/{ARCHITECTURE,FLOWS,VERSIONING,index.html,llms.txt}`, `llms.txt`, `.github/` governance manifests, and `skills/go-app-kit{,-expirywatch}/SKILL.md` to `v0.27.0` (`go-libs v0.21.0`, `go-fintech-india v0.16.0`).

## [0.26.0] - 2026-12-24

### Added
- mongo: Added MongoDB `PushDeviceStore` (`DefaultPushDeviceCollection`, `PushDeviceOption`, `WithPushDeviceClock`, `NewPushDeviceStore`, `EnsurePushDeviceIndexes`, `EnsureIndexes`, `UpsertDevice`, `RevokeDevice`, `ListActiveDevices`, `DeleteUserDevices`) satisfying `notifications.PushDeviceStore` with `notifications.NormalizePushDevice` validation, atomic unique `(tenant_id, device_id)` ownership rebinding (clearing `revoked_at` and stale opposite-transport credentials while preserving `_id` and `created_at` on update, with bounded `SERVER-14322` retry), owner-scoped idempotent `RevokeDevice`, ESR-indexed `device_id`-ordered `ListActiveDevices`, and DPDP/GDPR hard deletion via `DeleteUserDevices`.
- privacy: Added opt-in pre-audit string-value redaction (`WithValueRedactor`, `RedactSecretStringValues`, `RedactedPlaceholder`) running copy-on-write on JSON string values before `auditJSONBytes` while leaving object keys untouched (scrubbing embedded API keys, Slack user tokens, webhook signing secrets, and both complete and truncated/unterminated PEM private-key blocks across multiline/CRLF/RFC 1421 headers/inline base64/escaped newlines to `[REDACTED]` while preserving public certificates/keys and continuing to fail closed with `ErrSecretLeakDetected` on forbidden server-side secret field keys), and opt-in budget-truncation fallback (`BudgetTruncator`, `WithBudgetTruncation`, `ExportManifest.Truncated`) allowing callers to deterministically shed oversized collection slices when serialized output exceeds `MaxBytes` while still enforcing value redaction and fail-closed secret-leak auditing.

### Fixed
- notifications: Populated `webpush.notification` (`title`, `body`, sanitized `icon`, `badge`, `image`, and `tag`) alongside `webpush.fcm_options.link` (`ClickPath`), `notification`, and `data` (defaulting empty `PushPayload.Priority` to `PriorityNormal` for wire parity with `WebPushSender`) in `FCMSender` (`buildFCMRequestBody`) so Web FCM notifications render sanitized raster assets and open the validated `clickPath` cleanly across browsers.

### Changed
- dependencies: Updated submodule root dependency pins in `mongo/go.mod` and `storage/s3/go.mod` from `github.com/abeta-dev/go-app-kit v0.24.0` to `v0.25.0` with zero `replace` directives.

### Documentation
- docs: Verified AST-exact `docs/CODEGRAPH.md` (`993` exported root AST symbols across 20 root packages / 15 Depth-0 leaves + 4 adapter/contract subpackages; `privacy` `73`, `mongo` `189`, `storage/s3` `64`), updated `README.md`, `mongo/README.md`, `privacy/README.md`, `notifications/README.md`, `AGENTS.md`, `SECURITY.md` (`0.26.x` Active / Current, `v0.26.0`), `docs/{ARCHITECTURE,FLOWS,VERSIONING,index.html,llms.txt}`, `llms.txt`, `.github/` governance manifests, and `skills/go-app-kit{,-mongo,-privacy,-notifications}/SKILL.md` to `v0.26.0` (`go-libs v0.21.0`, `go-fintech-india v0.16.0`).

## [0.25.0] - 2026-12-24

### Added
- notifications: Added `SanitizePushAssetURL` validating push notification raster asset URLs (permitting application-relative `/` paths and absolute `https://` URLs with a valid non-empty IPv4/IPv6 literal without zone IDs or RFC 1123 ASCII hostname `1..253` chars with `1..63`-char `[A-Za-z0-9]`-bounded labels, non-numeric TLD, no trailing `:`, and optional port `1..65535`, plus a non-root, non-whitespace-only path while rejecting `.svg`/`.svgz` extensions across raw and percent-decoded paths, case, trailing whitespace/dots/slashes, dot segments, literal `;`-containing filenames, and `;...` matrix parameters, ASCII/C1 control characters, Unicode `Cf` format/BiDi/zero-width and line/paragraph separators, invalid UTF-8, backslashes, internal whitespace, protocol-relative prefixes or empty/double-slash `//` segments across both relative and absolute paths, userinfo, opaque/non-HTTPS schemes, malformed query escapes or unsafe query/fragment runes, any surviving `%` from multi-level percent encodings in paths, and `..` path traversal including space-padded and matrix-parameterized variants; validating `fallback` with the same rules and failing closed to `""` when `fallback` itself is unsafe) and enforced it centrally across `PushPayload.MarshalBounded`, `WebPushSender`, `FCMSender`, `APNSSender`, `PushDispatcher`, and `pushPayloadFromMessage`.

### Fixed
- outbox: Added optional `Now` (`func() time.Time`) clock source on `RelayConfig` (defaulting to `time.Now` when nil) and routed `Relay` lease-expiry checks, publish timeout bounding (using relative `context.WithTimeout` when `Now` is injected so past/future clocks do not prematurely expire or stall publish contexts), zero-timestamp deferral fallbacks, retry backoff scheduling, and graceful-shutdown lease releases through the injected clock, fixing false lease-expiry skips and stranded reschedules when pairing `Relay` with `MemoryStore` (`WithMemoryClock`) or custom clock providers.

### Changed
- dependencies: Updated submodule root dependency pins in `mongo/go.mod` and `storage/s3/go.mod` from `github.com/abeta-dev/go-app-kit v0.23.0` to `v0.24.0` with zero `replace` directives.

### Documentation
- docs: Verified AST-exact `docs/CODEGRAPH.md` (`988` exported root AST symbols across 20 root packages / 15 Depth-0 leaves + 4 adapter/contract subpackages; `notifications` `227`, `mongo` `178`, `storage/s3` `64`), updated `README.md`, `outbox/README.md`, `notifications/README.md`, `AGENTS.md`, `SECURITY.md` (`0.25.x` Active / Current, `v0.25.0`), `docs/{ARCHITECTURE,FLOWS,VERSIONING,index.html,llms.txt}`, `llms.txt`, `.github/` governance manifests, and `skills/go-app-kit{,-outbox,-notifications}/SKILL.md` to `v0.25.0` (`go-libs v0.21.0`, `go-fintech-india v0.16.0`).

## [0.24.0] - 2026-12-23

### Added
- mongo: Added optional UTC time-range bounds (`From`, `To`, `ErrInvalidTimeRange`) and safe case-insensitive literal substring search (`Query`, `MaxAuditQueryLength`, `ErrInvalidAuditQuery`, escaped with `regexp.QuoteMeta` across `action`, `actor_id`, `entity_type`, and `entity_id` with length/UTF-8/NUL bounds) to `AuditFilter` in `AuditStore.ListFiltered`; added `WithTimeout` (client-level `SetTimeout`, failing closed with `ErrInvalidConnectOption` on non-positive durations) and `WithNilSliceAsEmpty` (`BSONOptions.NilSliceAsEmpty`) options to `Connect`; and added the atomic `PoolClearedTotal` counter on `PoolMetrics` tracking `event.ConnectionPoolCleared` in `MetricsMonitor`.

### Fixed
- storage: Guarded nil and uninitialized `*ScopedStore` receivers fail-closed in `ScopeForKey` (returning `ErrNilStore` across `ScopeForKey`, `Put`, `Get`, `Head`, `Delete`, `PresignGet`, `PresignPut`, `PresignGetWithOptions`, `PresignPutWithLength`, `PresignPutWithOptions`, `PresignPost`, `PublicURL`, and `Promote`, while `SupportsPresignPost` returns `false`) instead of panicking on nil dereference.

### Changed
- dependencies: Updated submodule root dependency pins in `mongo/go.mod` and `storage/s3/go.mod` from `github.com/abeta-dev/go-app-kit v0.22.0` to `v0.23.0` with zero `replace` directives.

### Documentation
- docs: Verified AST-exact `docs/CODEGRAPH.md` (`987` exported root AST symbols across 20 root packages / 15 Depth-0 leaves + 4 adapter/contract subpackages; `mongo` `178`, `storage/s3` `64`), updated `README.md`, `storage/README.md`, `mongo/README.md`, `AGENTS.md`, `SECURITY.md` (`0.24.x` Active / Current, `v0.24.0`), `docs/{ARCHITECTURE,FLOWS,VERSIONING,index.html,llms.txt}`, `llms.txt`, `.github/` governance manifests, and `skills/go-app-kit{,-storage,-mongo}/SKILL.md` to `v0.24.0` (`go-libs v0.21.0`, `go-fintech-india v0.16.0`).

## [0.23.0] - 2026-12-23

### Added
- notifications: Added recipient-timezone and per-call quiet-hours controls on `PushDispatcher` (`WithPushRecipientTimezone`, `PushDispatchOption`, `WithDispatchTimezone`, `WithDispatchQuietHours`, `DispatchWithOptions`, `ErrMissingPushStore`) with deterministic 4-level `*time.Location` resolution (`WithDispatchTimezone` -> pre-loaded `WithPushRecipientTimezone` -> lexicographically smallest active `DeviceID` with valid IANA timezone -> `QuietHours` default/UTC, skipping invalid IANA strings and `"Local"` without short-circuiting valid fallbacks or redundant tzdata lookups) and fail-closed `ErrInvalidQuietHours` bounds enforcement, added `ConsentVersion` (`json:"consent_version,omitempty"`) to `PushDevice` with atomic update/clear semantics on shared-device rebinding, and added `ValidateWebPushSubscription`, `ValidatePushDevice`, and `NormalizePushDevice` enforcing canonical `PushTransport*` membership, ASCII control-character rejection, PostgreSQL DDL `VARCHAR` bounds (`platform`/`locale <= 32`, `timezone`/`appVersion`/`consentVersion <= 64`), RFC 8291 16-byte base64url auth secret validation (rejecting control characters and malformed padding), and real NIST P-256 curve validation via `ecdh.P256().NewPublicKey` (rejecting 65-zero-byte and off-curve points fail-closed with `ErrInvalidPushSubscription`).
- notifications/pgstore: Added PostgreSQL (`pgx/v5`) `PushDeviceStore` adapter (`DBOperator`, `Option`, `WithTableName`, `WithClock`, `ValidateTableName`, `Store`, `NewStore`, `UpsertDevice`, `RevokeDevice`, `ListActiveDevices`, `ErrMissingDB`, `ErrInvalidTableName`) alongside idempotent DDL (`notifications/ddl/001_push_devices.sql`) and integration suite (`notifications/pgstore/pgstore_integration_test.go`) enforcing unique `(tenant_id, device_id)` atomic rebinding (updating/clearing `consent_version`), NULL-safe `COALESCE` text / `'null'::jsonb` scanning, `json.RawMessage` `QueryExecModeSimpleProtocol` (PgBouncer) compatibility, active-device partial indexing in deterministic `device_id` order, and RFC 8291 P-256 subscription validation while keeping core `notifications` 100% `pgx`-free.

### Fixed
- notifications: Fixed `PushDispatcher.Dispatch` quiet-hours timezone resolution blindly reading `devices[0].Timezone` (missing valid timezones on subsequent or unsorted devices, ignoring explicit recipient preference timezones or per-user quiet hours, performing redundant location lookups across sorted devices, and accepting Go's non-IANA `"Local"` host timezone); enforced fail-closed `ErrInvalidQuietHours` on out-of-range hours (`< 0` or `> 23`) and `ErrMissingPushStore` on nil dispatcher/store; enforced canonical `PushTransport*` validation, ASCII control-char rejection, and DDL `VARCHAR` length ceilings in `ValidatePushDevice`/`NormalizePushDevice`; hardened `ValidateWebPushSubscription` against empty hostnames (`https://:443`), URL fragments (including bare trailing `#`), invalid TCP ports (`1..65535`), and `decodeBase64URL` against `\r\n` control-char smuggling and loose padding; eliminated cross-tenant delimiter collisions in `MemoryPushDeviceStore` using struct keys (`pushDeviceKey{tenantID, deviceID}`), preserved original `RevokedAt` on repeated `RevokeDevice` calls, and defensively cloned `WebPush.ExpirationTime` pointers via shared `cloneWebPushSubscription`.
- notifications/pgstore, outbox/pgstore: Passed JSONB parameters as `json.RawMessage` (and untyped `nil` for SQL `NULL` `web_push`) instead of raw `[]byte` so `pgx/v5` encodes valid JSON text rather than hex `bytea` (`SQLSTATE 22P02`) under `pgx.QueryExecModeSimpleProtocol` (e.g., Supabase PgBouncer transaction pooling), backed by both unit assertions and `//go:build integration` tests.

### Changed
- dependencies: Upgraded companion modules in root `go.mod` to `github.com/abeta-dev/go-libs v0.21.0` (70 root packages / 57 Depth-0 leaves) and `github.com/abeta-dev/go-fintech-india v0.16.0` (31 domain files / 471 exported AST symbols), upgraded submodule pins in `mongo/go.mod` and `storage/s3/go.mod` to `github.com/abeta-dev/go-app-kit v0.22.0` and `github.com/abeta-dev/go-libs v0.21.0` with zero `replace` directives, and synchronized companion truth pins across `scripts/check_version.sh`, `.github/module-agents.json`, `.github/copilot-instructions.md`, `.github/agents/`, `.github/instructions/docs.instructions.md`, docs, skills, and portal.

### Documentation
- docs: Verified AST-exact `docs/CODEGRAPH.md` (`987` exported root AST symbols across 20 root packages / 15 Depth-0 leaves + 4 adapter/contract subpackages; `notifications` `226`, `notifications/pgstore` `12`, `mongo` `173`, `storage/s3` `64`), updated `README.md`, `notifications/README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md` (`0.23.x` Active / Current, `v0.23.0`), `docs/{ARCHITECTURE,FLOWS,VERSIONING,index.html,llms.txt}`, `llms.txt`, `.github/` governance manifests, and `skills/go-app-kit{,-notifications}/SKILL.md` to `v0.23.0` (`go-libs v0.21.0`, `go-fintech-india v0.16.0`).

## [0.22.0] - 2026-12-23

### Added
- storage: Added `(*ScopedStore).SupportsPresignPost() bool` checking optional backing-store `SupportsPresignPost() bool` capability hooks before verifying `PostPresigner` support (failing closed for nil receivers, Cloudflare R2 endpoints, or unsupported backing stores).

### Fixed
- mongo: Aligned `ErrOAuthStateNotFound` (`oauthstate.ErrStateNotFound`), `ErrEmptyOAuthState` (`oauthstate.ErrEmptyState`), `ErrInvalidOAuthStateTTL` (`oauthstate.ErrInvalidTTL`), and `ErrEmptyUserID` (`cacheepoch.ErrEmptyUserID`) with their `go-libs` port sentinels and added compile-time `oauthstate.StateStore`, `cacheepoch.Store`, and `runtimesettings.WritableSource` assertions so `errors.Is` matches both `mongo` and `go-libs` sentinels (including `oauthstate.SealedStore` backed by `*OAuthStateStore`).
- storage, storage/s3: Hardened `(*ScopedStore).PresignPost`, `(*s3.Store).SupportsPresignPost`, and `(*s3.Store).PresignPost` to fail closed on nil/uninitialized stores and endpoints reporting `SupportsPresignPost() == false` (such as Cloudflare R2), returning `storage.ErrUnsupportedOperation` instead of minting unsupported POST forms.

### Changed
- storage/s3: Aliased `PresignedRequest`, `PresignPutOptions`, and `PresignedPost` to `storage.PresignedRequest`, `storage.PresignPutOptions`, and `storage.PresignedPost` so `*Store` directly satisfies `storage.OptionPresignGetter`, `storage.LengthPresignPutter`, `storage.OptionPresignPutter`, and `storage.PostPresigner` with full backwards compatibility.
- dependencies: Updated submodule pins in `mongo/go.mod` and `storage/s3/go.mod` from `github.com/abeta-dev/go-app-kit v0.20.0` to `v0.21.0` with zero `replace` directives.

### Documentation
- docs: Verified AST-exact `docs/CODEGRAPH.md` (`966` exported root AST symbols across 19 root packages / 15 Depth-0 leaves; `mongo` `173`, `storage/s3` `64`), updated `README.md`, `AGENTS.md`, `SECURITY.md` (`0.22.x` Active / Current, `v0.22.0`), `docs/{ARCHITECTURE,FLOWS,VERSIONING,index.html,llms.txt}`, `llms.txt`, `.github/` governance manifests, and `skills/go-app-kit/SKILL.md` to `v0.22.0` (`go-libs v0.20.0`, `go-fintech-india v0.15.0`).

## [0.21.0] - 2026-12-22

### Added
- privacy: Added zero-dependency DPDP/GDPR data-subject portability export and legal-hold-aware ordered idempotent erasure package (`Subject`, `ExportFormat`, `FormatJSON`, `FormatZIP`, `ErasureMode`, `ModeHardDelete`, `ModePseudonymize`, `StepStatus`, `StepStatusSucceeded`, `StepStatusFailed`, `DefaultMaxExportBytes`, `DefaultForbiddenKeys`, `SectionCollector`, `SectionFunc`, `NewSectionFunc`, `ExporterOption`, `WithMaxBytes`, `WithRequireTenant`, `WithForbiddenKeys`, `WithClock`, `WithFormat`, `Exporter`, `NewExporter`, `SectionDigest`, `ExportManifest`, `LegalHoldChecker`, `LegalHoldCheckFunc`, `LegalHoldStatus`, `ErasureStep`, `StepFunc`, `NewStepFunc`, `StepResult`, `OnStepCompleteFunc`, `OnCompleteFunc`, `ErasureOption`, `WithLegalHoldCheckers`, `WithErasureRequireTenant`, `WithRequireLegalHoldChecker`, `WithOnStepComplete`, `WithOnComplete`, `WithErasureClock`, `ErasureOrchestrator`, `NewErasureOrchestrator`, `ErasureReport`, `ErrInvalidSubject`, `ErrInvalidConfig`, `ErrDuplicateSection`, `ErrExportTooLarge`, `ErrSecretLeakDetected`, `ErrLegalHoldActive`, `ErrEmptyPipeline`, `ErrDuplicateStep`) featuring streaming `MaxBytes`-bounded section encoding before memory materialization, deterministic JSON bundles (embedding per-section digests) and ZIP archives (`manifest.json` + non-executable `0644` ZipSlip-guarded `sections/<name>.json`), iterative streaming JSON token secret-leak auditing (catching nested maps, slices, duplicate keys, camel/snake/kebab/delimited variants, expanded credential keys, Unicode format-char smuggling, and raw PEM private-key values without echoing secret values), fail-closed tenant and legal-hold evaluation before any mutating step runs, per-subject context-cancelable erasure locking, deterministic persisted partial-failure state (`StepStatus`, `FailedStep`, `PendingSteps`) for safe idempotent retry, and post-erasure hooks.
- upload: Added generic staged secure upload pipeline package atop `go-libs/fileguard` and stdlib ports (`Status`, `StatusPending`, `StatusScanning`, `StatusClean`, `StatusQuarantined`, `StatusRejected`, `StatusDeleted`, `CanTransition`, `PresignMethod`, `PresignPUT`, `PresignPOST`, `Record`, `TransitionPatch`, `Policy`, `StageRequest`, `StageResult`, `CompleteRequest`, `PresignedPut`, `PresignedPost`, `AVVerdict`, `GCReport`, `Store`, `MemoryStore`, `NewMemoryStore`, `ObjectStore`, `PostPresigner`, `ObjectStatter`, `CacheControlPresigner`, `CacheControlObjectStore`, `LegalHoldChecker`, `LegalHoldCheckerFunc`, `AVScanner`, `AVScannerFunc`, `Clock`, `IDGenerator`, `MetadataStripper`, `ScanEnqueuer`, `ScanVerdictHook`, `PipelineConfig`, `Pipeline`, `NewPipeline`, `Stage`, `Complete`, `ScanWorkerConfig`, `ScanWorker`, `NewScanWorker`, `ProcessScan`, `GCWorkerConfig`, `GCWorker`, `NewGCWorker`, `RunOnce`, `Delete`, `DefaultMaxSizeBytes`, `DefaultStageTTL`, `DefaultStagingPrefix`, `DefaultFinalPrefix`, `DefaultGCBatchSize`, `DefaultOrphanGrace`, `QuarantineCacheControl`, `ErrInvalidConfig`, `ErrInvalidFilename`, `ErrInvalidMIME`, `ErrSizeExceeded`, `ErrNotFound`, `ErrInvalidState`, `ErrHashMismatch`, `ErrLegalHoldActive`, `ErrMalwareDetected`, `ErrScannerUnavailable`, `ErrUnsupportedOperation`) featuring non-overlapping non-public staging/final/quarantine prefixes, `Cache-Control: private, no-store` (`QuarantineCacheControl`) binding on staging PUT and forensic quarantine relocation, R2-safe POST-to-PUT presign fallback, MIME-vs-extension spoofing and percent-encoded traversal rejection, pre-read `ObjectStatter` size checks, bounded `fileguard` deep content verification, fail-closed owner/tenant binding on `Complete`, constant-time SHA-256 verification across both promotion and `ScanWorker` tail-drained scanning, optional metadata stripping with staging rejection on failure, CAS-race-safe and panic-safe uncommitted object cleanup, fail-closed antivirus scanning (`ScanWorker`), and fail-closed legal-hold-aware garbage collection (`GCWorker`).
- lgtmclient: Added generic SSRF-hardened LGTM observability stack client package (`Client`, `New`, `Endpoints`, `Option`, `WithHTTPClient`, `WithHeaders`, `WithTimeout`, `WithCacheTTL`, `WithMaxResponseBytes`, `WithAllowPrivateNetworks`, `WithClock`, `WithProcRoot`, `DefaultTimeout`, `DefaultCacheTTL`, `DefaultMaxResponseBytes`, `DefaultProcRoot`, `DefaultLokiLimit`, `MaxLokiLimit`, `DefaultLokiSince`, `ComponentPrometheus`, `ComponentLoki`, `ComponentTempo`, `ComponentAlertmanager`, `ComponentGrafana`, `ComponentOTelCollector`, `ComponentPyroscope`, `ComponentNodeExporter`, `HostSourceNodeExporter`, `HostSourceProcFS`, `ComponentStatus`, `StackHealth`, `ProbeStack`, `InstantSample`, `QueryPrometheusInstant`, `LogEntry`, `QueryLokiLogs`, `Alert`, `ActiveAlerts`, `HostStats`, `ReadHostStats`, `ErrInvalidConfig`, `ErrInvalidEndpoint`, `ErrNotConfigured`, `ErrInvalidQuery`, `ErrHTTPStatus`, `ErrResponseTooLarge`, `ErrInvalidResponse`, `ErrHostStatsUnavailable`) atop `go-libs/urlguard` with fail-closed SSRF/base-URL/path-traversal validation (explicit `WithAllowPrivateNetworks` opt-in for VPC/Docker/loopback LGTM deployments), validated RFC 9110 `WithHeaders` auth/tenant header forwarding with secret-redacted errors, redirect blocking with bounded response draining, nil-safe concurrent singleflight-cached `ProbeStack` with panic-safe waiter recovery, bounded PromQL/LogQL/Alertmanager v2 queries with overflow-safe Loki time windows and deterministic stable sorting, and portable quote-aware `NodeExporter` + overflow-safe kernel-confined procfs host metrics reading.
- mongo: Added `RuntimeSettingsStore` (`DefaultRuntimeSettingsCollection`, `ErrEmptySettingKey`, `ErrInvalidSettingKey`, `ErrSettingVersionConflict`, `RuntimeSettingRecord` with `Version` and secret-redacted `String`/`GoString`, `RuntimeSettingsOption`, `WithRuntimeSettingsClock`, `NewRuntimeSettingsStore`, `Load`, `Set`, `SetIfVersion`, `Delete`, `GetEntry`, `ListEntries`) implementing `runtimesettings.Source` directly with nil-receiver/key validation, MongoDB `$currentDate`/`$$NOW` timestamps, atomic version increments, optimistic CAS (`SetIfVersion` with `$literal` injection safety), and 3-attempt bounded `SERVER-14322` upsert retry; added `OAuthStateStore` (`DefaultOAuthStateCollection`, `ErrEmptyOAuthState`, `ErrInvalidOAuthStateTTL`, `ErrOAuthStateExists`, `ErrOAuthStateNotFound`, `OAuthStateOption`, `WithOAuthStateClock`, `NewOAuthStateStore`, `EnsureOAuthStateIndexes`, `EnsureIndexes`, `Save`, `Consume`) storing SHA-256 hex digests of raw state tokens as `_id` (never plaintext at rest) with server `$$NOW`/`$dateAdd` expiry, `expireAfterSeconds: 0` TTL indexing, fail-closed duplicate-state rejection, and atomic single-use `FindOneAndDelete` consumption guarded by BSON `$type: "date"` + `$gt`; and added `CacheEpochStore` (`DefaultCacheEpochCollection`, `ErrEmptyUserID`, `ErrInvalidUserID`, `ErrCorruptCacheEpoch`, `CacheEpochOption`, `WithCacheEpochClock`, `NewCacheEpochStore`, `BumpGlobal`, `BumpUser`, `ReadEpochs`) providing atomic `FindOneAndUpdate` (`$inc` + `$currentDate` + upsert) global and per-user cache-eviction generation counters with fail-closed post-increment monotonicity checks, bounded `SERVER-14322` retry, and single-query dual counter reads.

### Changed
- dependencies: Upgraded companion modules in root `go.mod` to `github.com/abeta-dev/go-libs v0.20.0` (69 foundational packages) and `github.com/abeta-dev/go-fintech-india v0.15.0` (27 domain files), upgraded `mongo/go.mod` and `storage/s3/go.mod` to `github.com/abeta-dev/go-app-kit v0.20.0` and `github.com/abeta-dev/go-libs v0.20.0` with zero `replace` directives, and synchronized companion truth pins across `scripts/check_version.sh`, `.github/module-agents.json`, `.github/copilot-instructions.md`, `.github/agents/`, `.github/instructions/docs.instructions.md`, docs, skills, and portal.

### Documentation
- docs: Verified AST-exact `docs/CODEGRAPH.md` (`965` exported root AST symbols across 19 root packages / 15 Depth-0 leaves; `mongo` `173`, `storage/s3` `64`), updated `README.md`, `AGENTS.md`, `SECURITY.md` (`0.21.x` Active / Current, `v0.21.0`), `docs/{ARCHITECTURE,FLOWS,VERSIONING,index.html,llms.txt}`, `llms.txt`, `.github/` governance manifests, and `skills/go-app-kit/SKILL.md` to `v0.21.0` (`go-libs v0.20.0`, `go-fintech-india v0.15.0`).

## [0.20.0] - 2026-12-22

### Added
- mongo: Added `RevocationStore` (`DefaultRevocationCollection`, `RevocationOption`, `WithRevocationClock`, `NewRevocationStore`, `EnsureRevocationIndexes`, `IsRevoked`, `Revoke`, `SubjectRevokedAt`, `RevokeSubjectAt`) implementing `revocation.Backend` and `revocation.SubjectRevocationStore` with fail-closed error returns, unique `(kind, id)` and TTL `expires_at` indexes, atomic monotonic non-downgrading writes (including legacy-doc fallback without `revoked_at_ns` and BSON-date expiry type guards), permanent-entry `$$REMOVE` handling, and bounded context-aware `SERVER-14322` concurrent upsert retry; added reverse-chronological `AuditStore.ListFiltered` (`AuditFilter`, `DefaultAuditFilterLimit`, `MaxAuditFilterLimit`, `ErrEmptyTenantID`) returning `([]audit.Event, string, error)` with required `TenantID`, `$lt` `BeforeOrderID` keyset pagination (`nextBeforeOrderID`), and safe limit clamping (`50` default / `500` cap); added MongoDB v2 client bootstrap `Connect` and health helper `Ping` (`Pinger`, `ConnectOption`, `WithAppName`, `WithMaxPoolSize`, `WithMinPoolSize`, `WithConnectTimeout`, `WithServerAPI`, `WithMonitor`, `WithPoolMonitor`, `WithSkipPing`, `DefaultConnectTimeout`, `DefaultMaxPoolSize`, `ErrEmptyURI`, `ErrNilClient`, `ErrInvalidConnectOption`) with URI credential redaction on errors, unconditional `MinPoolSize <= MaxPoolSize` enforcement, and `ConnectTimeout`-bounded startup `Ping`; added generic `MetricsMonitor` (`NewMetricsMonitor`, `MonitorOption`, `WithDurationBuckets`, `WithMaxTrackedCommands`, `DefaultDurationBuckets`, `DefaultMaxTrackedCommands`, `DefaultMaxTrackedPoolConns`, `DurationBucket`, `CommandMetrics`, `PoolMetrics`, `MetricsSnapshot`, `CommandMonitor`, `PoolMonitor`, `Snapshot`) with nil-receiver safety, `RWMutex` fast-path command lookup, command-name sanitization, consistent snapshot totals, `ConnectionPoolClosed` cleanup, and bounded per-connection tracking; and implemented `audit.TailLoader` (`LastTail`) on `AuditStore` with bounded per-tenant high-water `order_id` tracking and `CreatedAt`-floor UUIDv7 timestamp clamping so `audit.NewRecorder` remains strictly monotonic across backward-skewed replicas without `ListByTenant` reversals or `E11000` chain deadlocks.
- storage: Added optional presigning capability interfaces (`OptionPresignGetter`, `LengthPresignPutter`, `OptionPresignPutter`, `PostPresigner`), shared presigned request/post types (`PresignedRequest`, `PresignPutOptions`, `PresignedPost`), `ErrUnsupportedOperation` sentinel, and forwarding methods on `ScopedStore` (`PresignGetWithOptions`, `PresignPutWithLength`, `PresignPutWithOptions`, `PresignPost` with fail-closed `ttl <= 0` and `CacheControl` boundary validation) alongside `PresignGetWithOptions` on `MemoryStore` and `LocalStore`.
- storage/s3: Added `WithPresignURLRewriter` (and `ScopedConfig.PresignURLRewriter`, validating rewritten URLs fail-closed with `storage.ErrInvalidBaseURL`) to rewrite presigned GET/PUT/POST URLs while preserving SigV4 query parameters, `IsR2Endpoint` and `SupportsPresignPost` for Cloudflare R2 capability detection, `Ping` (`ErrBucketNotFound`) and idempotent `EnsureBucket` health/bootstrap helpers, structural presign bridge methods (`PresignPutLengthRequest`, `PresignPutOptionRequest`, `PresignPostForm`) for seamless `ScopedStore` delegation, and `storage.OptionCopier` on `Store` by aliasing `CopyOptions` to `storage.CopyOptions` with zero breaking API changes.
- linkpreview: Added `WithDialFunc` (wrapping custom dialers with `urlguard.SafeDialFunc` so host validation, DNS resolution, and SSRF IP blocking remain active for deterministic offline testing), `WithSkipHosts` (case-insensitive exact and dot-delimited subdomain suffix matching for domains plus exact unmapped IPv4/IPv6 matching, returning domain-only fallback previews without outbound network calls after URL validation across both initial requests and HTTP redirects) and `WithHostPolicy` (custom per-host skip hook with fallback preview sanitization enforced on initial URLs and redirect hops), `CachedFetcher` (`NewCachedFetcher`, `CacheOption`, `WithCacheMaxEntries`, `WithPositiveTTL`, `WithNegativeTTL`, `WithCacheClock`, `DefaultCacheMaxEntries`, `DefaultPositiveTTL`, `DefaultNegativeTTL`) providing bounded LRU positive/negative TTL caching with canonical cache keys, key-size OOM caps, and context-cancelable singleflight request coalescing, `SanitizePreview` for idempotent UTF-8/text/BiDi/control-char and `http`/`https` URL hygiene on persisted or client-supplied `Preview` values, and `ExtractFirstURL` for single-pass `O(N)` extraction of the first valid `http`/`https` URL from prose while stripping trailing sentence punctuation and unmatched closing brackets and preserving balanced parentheses.
- outbox: Added optional `BackoffFunc` (`func(attempt int) time.Duration`) on `RelayConfig` so callers can plug custom retry backoff schedules (clamping negative durations to zero, capping extreme overflow durations at 30 days, recovering panics by falling back to `BackoffWithJitter`, and skipping backoff computation on terminal dead-letter failures) while defaulting to `BackoffWithJitter` when nil.
- notifications: Added custom email header support on `ResendSender` (`ResendOption`, `WithDefaultHeaders`, `DefaultHeaders` on `ResendConfig`, per-message `header:<Name>` metadata merging with case-insensitive override, and `ErrResendInvalidHeader` rejecting reserved RFC 5322/MIME/HTTP headers, CR/LF, Unicode C1/BiDi/line-separator controls, invalid UTF-8, and excessive header counts/lengths for RFC 8058 unsubscribe headers) and a generic Resend inbound webhook event parser (`ResendWebhookEvent`, `ResendWebhookData`, `ResendWebhookBounce`, `ParseResendWebhookEvent`, `VerifyAndParseResendWebhook`, `(*StandardWebhookVerifier).VerifyAndParseResendWebhook`, `IsPermanentSuppression`, `ErrInvalidResendWebhook`, `ResendEventEmailSent`, `ResendEventEmailDelivered`, `ResendEventEmailDeliveryDelayed`, `ResendEventEmailBounced`, `ResendEventEmailComplained`, `ResendEventEmailOpened`, `ResendEventEmailClicked`, `ResendEventEmailFailed`) pairing directly with `NewStandardWebhookVerifier` with sanitized errors and size-bounded pre-HMAC verification.

### Fixed
- avscan: Required `clamd`'s mandatory NUL (`\x00`) framing terminator before `io.EOF` in `readClamResponse` for `zPING` and `zINSTREAM` replies, failing closed with `ErrScannerUnavailable` (wrapping `io.ErrUnexpectedEOF`) on truncated or premature-EOF daemon connections instead of falsely accepting unterminated responses as clean or misclassifying immediate EOF as `ErrInvalidResponse`, rejecting unexpected trailing bytes after `\x00` with `ErrInvalidResponse` and non-EOF read errors returned alongside `\x00`, and avoiding double-wrapping `ErrScannerUnavailable` in `classifyTransportErr`.
- mongo: Hardened `OutboxStore.CancelPendingByFilter` against Go struct tag, custom `bson.Marshaler` / `bson.ValueMarshaler`, `$comment`-nesting, ReDoS `$regex`, forged BSON array-key, trailing-byte, and NUL-unterminated BSON bypasses by marshaling filters once to `bson.Raw`, enforcing strict `Validate()` + exact BSON byte-length checks and early depth bounds on every document and array, and recursively validating every serialized element and value before passing the exact validated BSON bytes to `deleteMany`.
- mongo: Scoped `AuditStore.AppendWithRetry` `E11000` conflict retries strictly to the exact `(tenant_id, prev_hash)` unique index token (rejecting prefix-colliding index names and `_id` primary-key collisions/forged payloads) so caller `_id` collisions fail fast without burning retries, and ensured `driverCollection.find` always closes MongoDB cursors under a bounded `context.WithoutCancel` timeout.
- storage: Prevented cross-scope `Cache-Control` leaks on `ScopedStore.Promote` when destination defaults are unset by defaulting `public/` -> `private/` promotions to `private, no-store`, clearing source `Cache-Control` on `private/` -> `public/` promotions across both server-side copy (`OptionCopier`/`Copier`/`CrossBucketCopier`) and streaming fallback paths, failing fast on honest `SizeBytes > maxBytes` before spilling to temp disk, releasing spooled temp files immediately after destination `Put`, rejecting Unicode `U+2028`/`U+2029` line/paragraph separators alongside control/BiDi runes in disposition/query overrides, and preventing degenerate traversal/separator-only filenames from fabricating `filename="download"`.
- storage/s3: Filtered forbidden HTTP/S3 control headers (`content-disposition`, `content-encoding`, `content-type`, `cache-control`, `x-amz-*`, `x-minio-*`, `sha256`, non-token keys, and unsafe header runes) in `extractMetadata` / `populateReplacedCopyDest`, stopped double-stripping `x-amz-meta-` in `extractMetadata` (blocking `X-Amz-Meta-X-Amz-Meta-*` metadata smuggling/overwrites), validated `extractCacheControl`, inherited `srcInfo.ContentType` on merge copies, hardened bucket names against path/query/control characters, defaulted unset `ScopedConfig.PrivateCacheControl` to `private, no-store`, and prevented `CopyFromStore` from silently inheriting source `Cache-Control` across stores.
- outbox/pgstore: Wrapped `MarkFailed` and `Reschedule` dedupe-conflict primary `UPDATE` statements inside a nested `SAVEPOINT` (`pgx.Tx.Begin` / `Commit` / `Rollback` with explicit `begin savepoint` / `release savepoint` / `rollback savepoint` error context) when the store runs on a caller `pgx.Tx`, preventing `SQLSTATE 23505` fallback recovery from aborting the outer caller transaction with `SQLSTATE 25P02`.

### Changed
- storage: Upgraded `PresignGetWithOptions` `Content-Disposition` formatting to RFC 5987 (`filename="..."` ASCII fallback plus `filename*=UTF-8''...`) via `go-libs/httputil.FormatContentDisposition`, and replaced `io.ReadAll` heap buffering in `ScopedStore.Promote` streaming fallbacks with a bounded `4 MiB` in-memory threshold + owner-only `0600` temp-file spooler hashing via `io.TeeReader` on the fly with guaranteed `sync.Once` cleanup.
- storage/s3: Upgraded `PresignGetWithOptions` `Content-Disposition` formatting to RFC 5987 via `go-libs/httputil.FormatContentDisposition` (adding `github.com/abeta-dev/go-libs v0.19.0` to `storage/s3/go.mod`), and skipped redundant `StatObject` RPCs in `CopyWithOptions`/`CopyFrom` whenever `ReplaceMetadata` is true and `ContentType` is non-empty.
- dependencies: Upgraded companion modules in root `go.mod` to `github.com/abeta-dev/go-libs v0.19.0` and `github.com/abeta-dev/go-fintech-india v0.14.0`, pinned `storage/s3/go.mod` to `github.com/abeta-dev/go-app-kit v0.19.0` (unifying `storage/s3.ErrInvalidCacheControl = storage.ErrInvalidCacheControl`) and `github.com/abeta-dev/go-libs v0.19.0`, pinned `mongo/go.mod` to `github.com/abeta-dev/go-app-kit v0.19.0` and `github.com/abeta-dev/go-libs v0.19.0`, and synchronized companion truth pins across `scripts/check_version.sh`, `.github/module-agents.json`, `.github/copilot-instructions.md`, `.github/agents/`, `.github/instructions/docs.instructions.md`, docs, skills, and portal.

### Documentation
- docs: Verified AST-exact `docs/CODEGRAPH.md` (`768` exported root AST symbols across 16 packages; `mongo` `132`, `storage/s3` `64`), updated `README.md`, `AGENTS.md`, `SECURITY.md` (`0.20.x` Active / Current, `v0.20.0`), `docs/{ARCHITECTURE,FLOWS,VERSIONING,index.html,llms.txt}`, `llms.txt`, `.github/` governance manifests, and `skills/go-app-kit/SKILL.md` to `v0.20.0` (`go-libs v0.19.0`, `go-fintech-india v0.14.0`).

## [0.19.0] - 2026-12-21

### Added
- storage: Added optional `CacheControl` metadata support on `PutInput` (`CacheControlValue`) and `ObjectMeta` (`SetCacheControl`) with strict printable US-ASCII (`0x20..0x7e`, `<= 1024` bytes) validation (`ErrInvalidCacheControl`), `CopyOptions`, `OptionCopier` (`CopyWithOptions` implemented on `MemoryStore` and `LocalStore`), `CrossBucketCopier` (`CanCopyFrom`, `CopyFromStore`), `VerifiedSHA256Store` (`VerifiedSHA256` implemented on `MemoryStore` and `LocalStore` to gate `expectedSHA256` trust on server-side `Promote` so spoofable client metadata can never bypass streaming digest verification), and `DefaultCacheControlProvider` (`DefaultCacheControl`) wired into `ScopedStore.Promote` (applying destination scope default `CacheControl` on cross-store streaming fallbacks, guarding unknown negative `SizeBytes`, cleaning up unverified or mismatched destinations under a bounded `context.WithoutCancel` timeout including on post-`Copy` `Head` errors, and propagating cleanup `Delete` and non-`ErrObjectNotFound` `Head` errors).
- storage/s3: Added `CacheControl` support on `Put` / `PutWithOptions` (`PutOptions`, `WithDefaultCacheControl`, `DefaultCacheControl`, `ErrInvalidCacheControl`) and server-side `CopyWithOptions` / `CopyFrom` (`CopyOptions` preserving `ContentType` and source `CacheControl` on merge across `ReplaceMetadata` branches), `CrossBucketCopier` (`CanCopyFrom`, `CopyFromStore`, `ErrIncompatibleStore`) wired into `NewScopedStore` (`ScopedConfig` `PublicCacheControl`, `PrivateCacheControl` validated upfront before shared-bucket normalization, `IdempotentDelete`) for zero-RAM cross-bucket `CopyObject` promotions, browser-safe `PresignPutWithOptions` (`PresignPutOptions` with `OmitContentLengthHeader` and optional `CacheControl` while keeping SigV4 `Content-Length` signing and cancel-first `ctx.Err()` ordering), and opt-in single-RPC `WithIdempotentDelete` (suppressing `NoSuchKey`/404 while still propagating `NoSuchBucket`/403/5xx/network errors, defaulting to `false` to preserve `ErrObjectNotFound` contract semantics).
- audit: Added `TailState` and optional `TailLoader` capability interface (`MemoryStore.LastTail`) so multi-replica writers clamp skewed clocks against persisted `(CreatedAt, ID)` tail coordinates.
- audit/pgstore: Implemented `Store.LastTail` returning `(hash, created_at, id)` for cross-replica monotonic clamping.
- outbox: Added optional `LeaseDurationProvider` capability interface (`MemoryStore.LeaseDuration`) validated in `NewRelay` against `PublishTimeout`.
- outbox/pgstore: Implemented `Store.LeaseDuration` for `outbox.LeaseDurationProvider` validation.
- dataport: Added `Job.RecordsDigest`, `ErrRecordsDigestMismatch`, and optional `CompareAndSwapJobStore` capability interface (`MemoryJobStore.CompareAndSwap`) closing `DryRun`-to-`Commit` payload TOCTOU tampering and multi-replica double-commit races.
- mongo: Exported `IsDuplicateKey` and `IsNotFound` helpers, implemented `OutboxStore.LeaseDuration` for `outbox.LeaseDurationProvider` validation, added `OutboxStore` extensions for pending cancellation (`CancelPendingByDedupeKey`, `CancelPendingBySubject`, `CancelPendingByFilter` unconditionally scoped to pending documents with recursive query-injection / degenerate-predicate validation returning `ErrEmptyFilter` or `ErrUnsafeFilter`, `ErrEmptyDedupeKey`), index-range-bounded backlog lag probing (`OldestDuePendingAt` backed by a partial `{status: 1, next_retry_at: 1}` index on `PENDING`), and bounded atomic `$push`/`$slice` burst coalescing with companion reader (`EnqueueCoalesceAppend`, `GetCoalescedItems`, `CoalesceAppendOptions`, `DefaultMaxCoalescedItems`, `ErrInvalidCoalesceField`, `ErrInvalidCoalesceMaxItems`, `KeepInitialSchedule`), and added `AuditStore.AppendWithRetry` (`DefaultAuditAppendAttempts`, `MaxAuditAppendAttempts`, `ErrAuditConflictExhausted`, `ErrNilBuildFunc`, `ErrTenantMismatch`, `ErrInvalidHashedEvent`) with monotonic clock-skew-safe `order_id` clamping, pre-hash immutability enforcement, and context-aware jittered retry backoff for concurrent `(tenant_id, prev_hash)` unique-index contention.

### Fixed
- storage/s3: Stopped trusting mutable user metadata `x-amz-meta-sha256` in `Head`/`Get` (returning empty `SHA256Hex` unless backed by a server-verified single-part `x-amz-checksum-sha256` digest) and stopped writing untrusted `x-amz-meta-sha256` on `Put`/`Copy`, preventing client-forged presigned PUT checksum bypasses during `ScopedStore.Promote`.
- storage: Gated `ScopedStore.Promote`'s zero-RAM `Copier` / `CrossBucketCopier` fast path on `VerifiedSHA256Store` whenever `expectedSHA256` is non-empty (falling back to streaming `Get` -> `sha256.Sum256` -> `Put` for unverified stores), cleaned up unverified or mismatched freshly-copied destinations under a bounded `context.WithoutCancel` timeout (including on post-`Copy` `Head` errors), and propagated cleanup `Delete` failures instead of discarding them.
- audit: Clamped event `(CreatedAt, ID)` against microsecond-normalized persisted `TailLoader` coordinates inside `ChainLocker` transactions to eliminate multi-replica clock-skew hash-chain forks, failed closed when `ChainLocker.LockTenant` returns an error with `locked=false`, invalidated per-tenant tail cache on `Append`/commit errors to prevent permanent tenant write lockouts on non-`ChainLocker` stores, deferred tail-state advancement until after `LockTenant` commits, and canonicalized `json.Number` values inside `ComputeHashV2` using a bounded `O(N)` RFC 8259 decimal string canonicalizer so PostgreSQL `JSONB` numeric round-trips (`1e-7` vs `0.0000001`, `1.0` vs `1`) verify identically without `big.Rat` CPU DoS.
- audit/pgstore: Aligned `tenantTailQuery` (`WHERE COALESCE(metadata->>'tenant_id', '') = $1`) with expression index `idx_audit_tenant_chain_tail`, upgraded 32-bit `pg_advisory_xact_lock(hashtext($1))` to 64-bit table-namespaced `pg_advisory_xact_lock(hashtextextended($1, 0))`, executed error rollbacks with a bounded `context.WithoutCancel` timeout, and guarded `REVOKE ... FROM app_user` in `audit/ddl/001_audit_logs.sql` with a `pg_roles` existence check for Supabase/RDS compatibility.
- outbox: Prevented graceful-shutdown parent `context.Canceled` from incrementing `retry_count` or dead-lettering healthy events (releasing all remaining leased batch events via `Rescheduler` without retry increment when supported, preserving prior batch errors, and avoiding `MarkFailed` even when publishers return unwrapped cancel errors), validated `LeaseDurationProvider.LeaseDuration() >= 5s` and `> PublishTimeout` fail-closed in `NewRelay`, and aligned `outbox/pgstore` SQL lease intervals to exact milliseconds matching `LeaseDuration()`.
- notifications: Extracted `defaultBroker.sendInternal` and synchronized concurrent `Broker.Close()` calls via `sync.Once` so queued `SendAsync` messages finish draining cleanly instead of failing with `ErrBrokerClosed`, fixed the `math.MinInt64` duration overflow bypass on far-future timestamps (e.g., year `2500`) in `WebhookVerifier.Verify`, and replaced `QuietHours.NextAllowedTimeIn`'s `candidate.ZoneBounds()` jump with monotonic hour/transition stepping to eliminate multi-month `Europe/London` and multi-day `America/New_York` DST spring-forward jumps.
- dataport: Verified canonical SHA-256 `RecordsDigest` (case-normalized) and positive `ValidCount` before invoking `CommitFunc`, persisted `StatusCommitted` and `StatusRolledBack` via bounded `context.WithoutCancel`, and used atomic `CompareAndSwapJobStore` transitions when supported.
- avscan: Zeroed pooled `zINSTREAM` chunk buffers via `clear(*bufPtr)` before returning them to `sync.Pool` to prevent cross-request PII retention, hardened `writeFull` bounds against zero/out-of-range writes (`io.ErrShortWrite`), and bounded consecutive zero-progress reads in `streamInstream` and `readClamResponse` (`io.ErrNoProgress`).
- mongo: Fixed `OutboxStore` `serverPipeline` `transitionUpdate.build` dropping `extraUnset` fields from `$unset`.
- ci/governance: Hardened `Module Code-Owner Agent Review` (`scripts/check_pr_review_gate.py`, `.github/workflows/module-agent-review.yml`, `scripts/module_agent_review.sh`) to block approval, dismiss stale bot approvals, and post `HOLD` whenever unresolved review threads, active `CHANGES_REQUESTED`, blocking `HEAD` review markers (`NEEDS FIXES`, `VERDICT: BLOCK`, `**[P0`, `**[P1`), or failed `ruthless-pr-audit` checks exist, and added local tracking-prefix and forbidden-brand hygiene enforcement to `scripts/module_agent_review.sh`.

### Changed
- dependencies: Upgraded companion dependencies in root `go.mod` to `github.com/abeta-dev/go-libs v0.17.0` and `github.com/abeta-dev/go-fintech-india v0.12.0`; upgraded `mongo/go.mod` to `github.com/abeta-dev/go-libs v0.17.0` and `github.com/abeta-dev/go-app-kit v0.18.0` (eliminating all transitive `github.com/jackc/pgx/v5` entries from `mongo/go.mod` and `mongo/go.sum` and reusing `outbox.NormalizeEvent`); upgraded `storage/s3/go.mod` to `github.com/abeta-dev/go-app-kit v0.18.0` (enabling direct `MaxObjectBytes` / `storagetest.RunStoreSuite` contract verification).
- governance: Updated companion dependency truth pins in `scripts/check_version.sh`, `.github/module-agents.json`, `.github/copilot-instructions.md`, `.github/agents/docs-sync.agent.md`, `.github/agents/pr-reviewer.agent.md`, and `.github/instructions/docs.instructions.md` to `go-libs v0.17.0` and `go-fintech-india v0.12.0`, and exempted historical `removed in` / `retired in` notices in `scripts/check_docs_guardrails.sh` companion-version drift detection.

### Documentation
- docs: Regenerated `docs/CODEGRAPH.md` (`718` exported root AST symbols; `storage` `90`, `mongo` `84`, `storage/s3` `52`), updated `storage/README.md`, `storage/s3/README.md`, `mongo/README.md`, `README.md`, `AGENTS.md`, `SECURITY.md` (`0.19.x` Active / Current, `v0.19.0`), `docs/{ARCHITECTURE,FLOWS,VERSIONING,index.html,llms.txt}`, `llms.txt`, and `skills/go-app-kit{,-audit,-dataport,-storage,-storage-s3,-mongo}/SKILL.md` to `v0.19.0`.

## [0.18.0] - 2026-12-19

### Added
- audit: Added v1-to-v2 hash-chain migration, paginated epoch verification, and multi-replica locking primitives (`MetadataHashVersionKey`, `MetadataHashEpochKey`, `HashEpochV1ToV2`, `ResolveHashVersion`, `ComputeHashForVersion`, `VerifyChainAcrossEpochs`, `VerifyChainAcrossEpochsFrom`, `ChainLocker`, `ErrUnsupportedHashVersion`, `ErrHashVersionDowngrade`, plus `ChainVerification.FinalVersion`/`LastHash`) using a cohesive Strategy codec registry, monotonic UUIDv7 event IDs with strictly non-decreasing per-tenant `(CreatedAt, ID)`, per-tenant cancelable ref-counted semaphores, `UseNumber()` canonical JSON round-trip parity across empty maps/`int64 > 2^53`/nested structs, authenticated `MetadataHashEpochKey`, struct-vs-metadata hash conflict checks, fail-closed `WithHashVersion`, and stack-buffered zero-alloc framing, covered by `audit/testdata/v1_chain.json`.
- audit/pgstore: Added multi-replica PostgreSQL advisory-lock serialization (`TxBeginner`, `WithAdvisoryLock`, `LockTenant` executing `pg_advisory_xact_lock(hashtext(tenant_id))`), `UseNumber()` JSONB decoders (`DecodeJSONMap`, `DecodeDiff`), `ErrMissingDB` alias, non-empty hash filtering in `LastHash`, and tenant chain tail / partition fork-protection indexes in `audit/ddl/001_audit_logs.sql`.
- outbox: Added `NormalizeEvent` helper (with UTC normalization for all non-zero timestamps) so store adapters (`MemoryStore`, `outbox/pgstore.Store`, and optional submodules) share a single event-defaulting implementation.
- outbox/pgstore: Added fail-closed `ErrDedupeKeyDisabled` sentinel when `Event.DedupeKey` is supplied without `WithDedupeKeySupport(true)`, unified fetch CTE generation, and standardized `"outbox/pgstore: "` error prefixes across all operations.
- linkpreview: Added adapter-friendly URL/SSRF and content-encoding taxonomy sentinel errors (`ErrEmptyURL`, `ErrURLTooLong`, `ErrInvalidURL`, `ErrSchemeNotAllowed`, `ErrUserInfoNotAllowed`, `ErrHostNotAllowed`, `ErrBlockedIP`, `ErrResolutionFailed`, `ErrTooManyRedirects`, `ErrUnsupportedContentEncoding`) wrapped via `Unwrap() []error` alongside `ErrUnsafeURL` and the underlying `urlguard.Err*` cause (sanitizing internal DNS resolver IPs and raw redirect URLs out of `.Error()` while preserving `errors.Is`/`errors.As` diagnostics and `urlguard.ErrSchemeNotAllowed` parity).

### Changed
- outbox/pgstore: Inlined PostgreSQL query, scan, and lease-fencing logic directly into `outbox/pgstore` (`Store`), removing delegation to deprecated `outbox.NewPGStore`.
- examples/invoice_service: Migrated `InvoiceRequest`, `InvoiceService`, and `NewInvoiceService` from removed `outbox.DBOperator`/`outbox.Store` to `outbox/pgstore.DBOperator` and a local `OutboxStore` interface, decomposed `ProcessInvoice` into focused SRP helpers, unified clock reads, and propagated `outbox.NewEvent` and `SendAsync` errors.
- governance: Promoted core `audit` and `outbox` to the zero-`pgx` dependency tier in `scripts/check_leaf_imports.sh` (only `audit/pgstore` and `outbox/pgstore` allow `pgx/v5`), scoped `REMOVED_SYMBOLS` per package in `scripts/verify_changelog_symbols.sh`, and added a removed-`v0.18.0`-symbol documentation guardrail in `scripts/check_docs_guardrails.sh`.

### Removed
- audit: Removed N+2 deprecated PostgreSQL shim (`NewPGRecorder`, `DBOperator`, `Config`, `Option`, `WithTableName`, `WithSyncFallbackTimeout`; deprecated since `v0.14.0`, eligible in `>= v0.16.0`). Use `github.com/abeta-dev/go-app-kit/audit/pgstore.NewRecorder` instead.
- outbox: Removed N+2 deprecated PostgreSQL shim (`NewPGStore`, `DBOperator`, `Store`, `StoreOption`, `Dialect`, `DialectPostgres`, `WithDialect`, `WithTableName`, `WithLeaseDuration`, and `RelayConfig.Store`; deprecated since `v0.14.0`, eligible in `>= v0.16.0`). Use `github.com/abeta-dev/go-app-kit/outbox/pgstore.NewStore` and `RelayConfig.RelayStore` instead. Note: root `go.mod` still retains `github.com/jackc/pgx/v5` solely because `audit/pgstore`, `outbox/pgstore`, `examples/invoice_service`, and `outbox/pgstore/pgstore_integration_test.go` live inside the root module.

### Documentation
- docs: Added `v0.18.0` migration notes in `docs/VERSIONING.md`, updated `README.md`, `AGENTS.md`, `SECURITY.md` (`0.18.x` Active / Current, `v0.18.0`), `docs/{ARCHITECTURE,FLOWS,CODEGRAPH,index.html,llms.txt}`, `llms.txt`, and `skills/go-app-kit-{audit,outbox,linkpreview}/SKILL.md` to `v0.18.0`.

## [0.17.0] - 2026-12-19

### Added
- storage: Added `MaxObjectBytes` capability method on `MemoryStore` and `LocalStore` and DIP/OCP capability discovery in `ScopedStore.Promote` so custom `Store` adapters (including `storage/s3`) automatically enforce their configured maximum object byte limits during `Promote`.
- storage/storagetest: Added zero-dependency reusable contract test suite (`RunStoreSuite`) in the root module verifying `Put`/`Get`/`Head`/`Delete`, defensive metadata isolation, special-character keys, `MaxObjectBytes` / `ErrObjectTooLarge`, presigning, and optional `storage.Copier` semantics for any `storage.Store` without pulling third-party SDKs.
- storage/s3: Added optional S3-compatible adapter submodule (`github.com/abeta-dev/go-app-kit/storage/s3`, own `go.mod`, `github.com/minio/minio-go/v7`) supporting AWS S3, Cloudflare R2, and MinIO while keeping the root module SDK-free. Ships `NewClient` and `ClientConfig` (fail-closed HTTPS default via `InsecureHTTP`, strict `host[:port]` endpoint validation, explicit `Region` guidance), `Store`, `NewStore`, `Option`, `WithMaxObjectBytes`, `WithKeyPrefix`, `WithClock`, `MaxObjectBytes` (implementing `storage.Store` and `storage.Copier` via server-side `CopyObject`, zero-buffer `io.ReadSeeker` fast-path and `0600` temp-file spill for non-seekable `Put` streams, strict metadata sanitization blocking `x-amz-*`/`x-minio-*`/standard headers/reserved `sha256`, and non-masking `NoSuchBucket` error handling), SigV4 `Content-Length`-bound `PresignPutWithLength` (`PresignedRequest`), policy-constrained `PresignPost` (`PresignedPost`, checking all policy setter errors; AWS S3/MinIO — use `PresignPutWithLength` on Cloudflare R2), attachment-safe `PresignGetWithOptions`, tenant-prefixed `NewScopedStore` (`ScopedConfig`, appending escaped `TenantPrefix` to `PublicBaseURL`), and sentinels (`ErrNilClient`, `ErrEmptyBucket`, `ErrInvalidEndpoint`, `ErrEmptyCredentials`, `ErrInvalidKeyPrefix`, `ErrInvalidContentLength`, `ErrInvalidMetadata`).

### Changed
- governance: Registered `storage/storagetest` (`check_leaf_imports.sh`, `CODEOWNERS`, `module-agents.json`, `README.md`) and `storage/s3` (`scripts/check_submodules.sh` enforcing `100.0%` offline coverage, `scripts/module_agent_review.sh` supporting combined root-package + nested-submodule coverage/linting, `scripts/test_verify_release.sh` verifying two-segment `storage/s3/vX.Y.Z` tags, `.github/workflows/ci.yml` `submodules` + `govulncheck` + CycloneDX SBOM, `.github/workflows/codeql.yml`, `.github/workflows/release.yml`, `.github/CODEOWNERS`, and `.github/module-agents.json`), keeping root `go.mod`/`go.sum` free of `minio-go`.

### Documentation
- docs: Added `storage/s3/README.md` and `skills/go-app-kit-storage-s3/SKILL.md`, updated `README.md`, `AGENTS.md`, `SECURITY.md` (`0.17.x` Active / Current, `v0.17.0`), `docs/{ARCHITECTURE,FLOWS,CODEGRAPH,VERSIONING,index.html,llms.txt}`, `llms.txt`, and `skills/go-app-kit-storage/SKILL.md` to `v0.17.0`.

## [0.16.0] - 2026-12-18

### Added
- mongo: Added the optional `mongo` adapter submodule (`github.com/abeta-dev/go-app-kit/mongo`, own `go.mod`, `go.mongodb.org/mongo-driver/v2`) so the root module stays driver-free. Ships `LeaseStore` (`NewLeaseStore`, `EnsureLeaseIndexes`, `WithLeaseClock`; `scheduler.LeaseStore` + `scheduler.LeaseRenewer` with server `$$NOW` and sub-ms TTL rounding), `OutboxStore` (`NewOutboxStore`, `EnsureOutboxIndexes`, `WithOutboxLeaseDuration`, `WithOutboxClock`; `outbox.RelayStore` + `outbox.Enqueuer` + `outbox.Rescheduler` with ESR partial polling indexes, server `$$NOW` leasing, mid-batch partial return safety, UUID lease-token + terminal-status fencing, bounded `DedupeKey` coalescing retries, and `Reschedule`), `AuditStore` (`NewAuditStore`, `EnsureAuditIndexes`, `ListByTenant`, `ListByTenantAfter`, `DefaultAuditListLimit`; append-only `audit.Store` over a narrow `appendReader` seam with monotonic UUIDv7 ordering, partial unique `(tenant_id, prev_hash)` fork protection, and `UseNumber()` JSON decoding), `FeatureFlagStore` (`NewFeatureFlagStore`, `EnsureFeatureFlagIndexes`; Unicode/control key validation and `SERVER-14322` concurrent upsert retry), and `IdempotencyStore` (`NewIdempotencyStore`, `EnsureIdempotencyIndexes`, `WithIdempotencyLockTTL`, `WithIdempotencyResponseTTL`, `DefaultLockTTL`, `DefaultResponseTTL`, `ErrEmptyKey`, `ErrInvalidTTL`, `ErrIdempotencyLockLost`, `ErrIdempotencyContended`; server `$$NOW`, fenced `Save`, and BSON-safe header encoding), with `ErrNilCollection` for nil collections.

### Changed
- governance: Added multi-module release and security coverage across `.github/workflows/release.yml`, `scripts/verify_release.sh`, `scripts/check_tag_readiness.sh`, `scripts/check_version.sh`, `Makefile` (`tag-release` auto-discovering nested `go.mod` submodules for `mongo/vX.Y.Z` tagging, `proxy.golang.org` verification, and isolated consumer builds), `.github/workflows/ci.yml` (`submodules` job against `mongo:7` + `govulncheck` and CycloneDX SBOM across nested submodules), `.github/workflows/codeql.yml` (manual multi-module build), `scripts/check_submodules.sh` (root dependency isolation, `go mod verify`, gofmt, `go vet`, `golangci-lint`, `-race`, `>= 90.0%` offline unit coverage floor, and `100.0%` integration coverage with fail-loudly `REQUIRE_INTEGRATION=1`), `@go-app-kit-mongo-agent` (`mongo/` in `.github/CODEOWNERS` and `.github/module-agents.json`, `skills/go-app-kit-mongo/SKILL.md`), and nested-module-aware linting/coverage in `scripts/module_agent_review.sh`.

### Documentation
- docs: Added `mongo/README.md`, the optional-submodule sections in `README.md`, `AGENTS.md`, `docs/ARCHITECTURE.md`, `docs/VERSIONING.md` (nested-module tag convention), `docs/FLOWS.md`, `docs/CODEGRAPH.md`, `docs/index.html`, `llms.txt`, and `docs/llms.txt`, and synchronized `SECURITY.md` (`0.16.x` Active / Current, `v0.16.0`) and all version references to `v0.16.0`.

## [0.15.1] - 2026-12-18

### Changed
- dependencies: Upgraded companion modules in `go.mod` to `github.com/abeta-dev/go-libs v0.15.0` (64 foundational packages, adding `fileguard`, `oauthstate`, `revocation`, `tokenmgr`, `batcher`, `runtimesettings`, `idgen`, `buildinfo`, hardened `urlguard` single-label hostname rejection & `WithMaxRedirects(0)` / `WithAllowSingleLabelHost`, and expanded `csvimport`, `cryptoutil`, `piimask`, `env`, `httpmw`, `ginmw`, `impersonation`, `health`, `securityheaders`, `sse`) and `github.com/abeta-dev/go-fintech-india v0.11.0` (26 domain files, 385 exported symbols, overflow-safe GST/`Money`/Form 24Q/challan arithmetic, stateless & inclusive CGST Rule 35 / Section 170 rounding, GST 2.0 `GSTSlab40`, `CalculateBaseTDS`, Rule 119A(c) Section 201(1A) interest, and ITA 2025 Section `393(1)` concordance).
- linkpreview: Delegated single-label hostname blocking and exact `WithMaxRedirects(0..math.MaxInt)` enforcement directly to `go-libs/urlguard v0.15.0` in `NewFetcher` and `HTTPFetcher.checkRedirect`, removing redundant private-IP probing and off-by-one redirect workarounds while preserving strict `http`/`https` redirect scheme enforcement, unconditional redirect credential stripping, and opt-in `urlguard.WithAllowSingleLabelHost(true)` pass-through.
- governance: Updated dependency truth pins in `scripts/check_version.sh`, `.github/module-agents.json`, `.github/copilot-instructions.md`, `.github/agents/docs-sync.agent.md`, `.github/agents/pr-reviewer.agent.md`, and `.github/instructions/docs.instructions.md` to `go-libs v0.15.0` and `go-fintech-india v0.11.0`.

### Documentation
- docs: Updated `docs/CODEGRAPH.md` (`linkpreview/linkpreview.go` coordinates, `685` exported `file:line` AST symbols) and synchronized `README.md`, `AGENTS.md`, `SECURITY.md` (`0.15.x` Active / Current, `v0.15.1`), `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/VERSIONING.md`, `docs/index.html`, `llms.txt`, and `docs/llms.txt` to `v0.15.1`.

## [0.15.0] - 2026-12-17

### Added
- avscan: Added zero-dependency pluggable malware and antivirus scanning package (`Scanner`, `Result`, `DialFunc`, `Option`, `WithDialTimeout`, `WithIOTimeout`, `WithChunkSize`, `WithMaxBytes`, `WithDialer`, `WithFailOpen`, `ClamAVScanner`, `NewClamAVScanner`, `Ping`, `Scan`, `NoopScanner`, `NewNoopScanner`, `FuncScanner`, `DefaultDialTimeout`, `DefaultIOTimeout`, `DefaultChunkSize`, `MinChunkSize`, `MaxChunkSize`, `DefaultMaxBytes`, `MaxResponseBytes`, `ErrInfected`, `ErrScannerUnavailable`, `ErrMaxSizeExceeded`, `ErrInvalidResponse`, `ErrInvalidConfig`) supporting ClamAV TCP and Unix domain socket `zPING` / chunk-framed `zINSTREAM` scanning with `sync.Pool` chunk buffers, fail-closed defaults (including early `FOUND` / unprefixed `INSTREAM size limit exceeded. ERROR` recovery with 2s-capped early-verdict deadlines), bounded `NoopScanner`, overflow-safe stream/response limits, per-chunk loop cancellation checks, and LIFO-safe `context.AfterFunc` socket cancellation.
- linkpreview: Added SSRF-hardened OpenGraph, Twitter Card, and HTML link metadata fetcher atop `go-libs/urlguard` (`Fetcher`, `Preview`, `Option`, `WithHTTPClient`, `WithURLGuardOptions`, `WithTimeout`, `WithMaxBodyBytes`, `WithMaxTitleLength`, `WithMaxDescriptionLength`, `WithUserAgent`, `WithAllowedContentTypes`, `WithMaxRedirects`, `HTTPFetcher`, `NewFetcher`, `Fetch`, `DefaultTimeout`, `DefaultMaxBodyBytes`, `DefaultMaxTitleLength`, `DefaultMaxDescriptionLength`, `DefaultMaxRedirects`, `DefaultUserAgent`, `ErrUnsafeURL`, `ErrUnsupportedContentType`, `ErrHTTPStatus`, `ErrInvalidConfig`) featuring HTTPS-only override support, DNS-rebinding-resistant dialing (fail-closed rejection of non-`*http.Transport` custom transports, cleared legacy `Dial`/`DialTLS`, disabled ambient proxies, bounded TLS/header timeouts, and explicit `WithTimeout` precedence), bounded single-stream `gzip` wire decoding (`DisableCompression: true` + `io.LimitReader` + `Multistream(false)`), single-label hostname rejection, redirect credential stripping, incremental `O(N)` head scanning with `<template>` inert subtree skipping, unquoted attribute apostrophe safety, HTML5 short/bang comment handling, bounded URL candidate lists, control-char/BiDi text sanitization, and extracted URL re-validation.

### Changed
- governance: Expanded `go-app-kit` from 10 to 12 core packages (`avscan`, `linkpreview`; 14 library packages including `audit/pgstore` and `outbox/pgstore`, plus `examples/invoice_service`) and from 11 to 13 Module Code-Owner Agents (`@go-app-kit-avscan-agent` + `skills/go-app-kit-avscan/SKILL.md`, `@go-app-kit-linkpreview-agent` + `skills/go-app-kit-linkpreview/SKILL.md`), updating `scripts/check_leaf_imports.sh`, `scripts/check_version.sh`, `.github/CODEOWNERS`, `.github/module-agents.json`, `.github/copilot-instructions.md`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/instructions/*.instructions.md`, and `.github/agents/*.agent.md`.

### Documentation
- docs: Regenerated `docs/CODEGRAPH.md` across all 12 core packages, 2 adapter subpackages (`audit/pgstore`, `outbox/pgstore`), and `examples/invoice_service` (`685` exported `file:line` AST symbols) and synchronized `README.md`, `AGENTS.md`, `SECURITY.md` (`0.15.x` Active / Current), `CONTRIBUTING.md`, `avscan/README.md`, `linkpreview/README.md`, `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/VERSIONING.md`, `docs/index.html`, `llms.txt`, `docs/llms.txt`, and `skills/*/SKILL.md` to `v0.15.0`.

## [0.14.0] - 2026-12-17

### Added
- audit: Added canonical length-prefixed hash-chaining v2 (`HashVersion`, `HashVersionV1`, `HashVersionV2`, `ComputeHashV2`, `VerifyChainV2`) covering the full event integrity envelope (`TenantID`, `Actor`, `BeforeState`, `AfterState`, `Diff`, `Metadata`, `PrevHash`), driver-agnostic persistence (`Store`, `ErrMissingStore`, `MemoryStore`, `NewMemoryStore`, `RecorderOption`, `WithWorkers`, `WithQueueSize`, `WithLogger`, `WithQueueFullPolicy`, `WithRecorderSyncFallbackTimeout`, `WithHashVersion`, `NewRecorder`), and `ValidateTableName`.
- audit/pgstore: Added dedicated PostgreSQL adapter subpackage (`DBOperator`, `Option`, `WithTableName`, `Store`, `NewStore`, `Config`, `NewRecorder`) implementing `audit.Store` with cold-start tail-hash loading and tenant-scoped chain lookups.
- outbox: Added driver-agnostic relay and enqueue adapters (`RelayStore`, `Enqueuer`, `Rescheduler`, `MemoryStore`, `MemoryStoreOption`, `WithMemoryLeaseDuration`, `WithMemoryClock`, `NewMemoryStore`, `ValidateTableName`), deferral without retry increment (`ErrDeferred`, `DeferError`, `DeferUntil`, `AsDeferUntil`), and pending-event coalescing via `DedupeKey`.
- outbox/pgstore: Added dedicated PostgreSQL adapter subpackage (`ErrMissingDB`, `DBOperator`, `Option`, `WithTableName`, `WithLeaseDuration`, `WithDedupeKeySupport`, `Store`, `NewStore`) implementing `outbox.RelayStore`, `outbox.Rescheduler`, and `outbox.Enqueuer` with optional `DedupeKey` upsert coalescing (`outbox/ddl/003_outbox_dedupe_key.sql`).
- storage: Added `ErrInvalidSignature` sentinel error and optional zero-RAM `Copier` capability interface (`Copy` implemented on `MemoryStore` and `LocalStore` and automatically utilized by `ScopedStore.Promote` when source and destination share a backing store).
- notifications: Added structured PII-free provider errors and Resend metadata upgrades (`ProviderError`, `ResendTag`, `ResendSendResult`, `ErrResendInvalidTags`, `SendWithResult`), pre-resolved timezone methods on `QuietHours` (`IsQuietIn`, `NextAllowedTimeIn`), and Standard Webhooks / Svix signature verification (`HeaderStandardWebhookID`, `HeaderStandardWebhookTimestamp`, `HeaderStandardWebhookSignature`, `HeaderSvixID`, `HeaderSvixTimestamp`, `HeaderSvixSignature`, `ErrInvalidWebhookSecret`, `ErrMissingWebhookID`, `StandardWebhookOption`, `WithStandardWebhookTolerance`, `WithStandardWebhookClock`, `StandardWebhookVerifier`, `NewStandardWebhookVerifier`, `SignStandardWebhook`, `VerifyStandardWebhook`).
- scheduler: Added multi-replica thundering-herd jitter (`WithJitter`, `WithRandInt64N`), optional periodic background lease renewal (`LeaseRenewer`, `WithLeaseRenewInterval`, implemented on `MemoryLeaseStore` with `MemoryLeaseOption` / `WithMemoryLeaseClock`), and completion lease release (`WithReleaseOnComplete`).

### Fixed
- audit: Fixed `pgRecorder` chain corruption bug by serializing writes under a context-cancelable semaphore, loading the persisted tail hash on cold start when the operator supports `QueryRow`, and never advancing in-memory `lastHash` before database persistence succeeds; normalized event timestamps to UTC microsecond precision for PostgreSQL `TIMESTAMPTZ` round-trip verification parity, unconditionally filtered reserved `tenant_id` from `canonicalMetadataJSON` and stripped spoofed `metadata["tenant_id"]` on global events (`TenantID == ""`) in `audit/pgstore` to prevent cross-tenant hash-chain poisoning, isolated global `LastHash(ctx, "")` queries from tenant-scoped rows, deep-cloned nested maps/slices before async submission, and delayed `NewPGRecorder` workerpool allocation until after option validation.
- outbox: Prevented `SQLSTATE 23505` retry/reschedule livelocks in `outbox/pgstore` when `WithDedupeKeySupport(true)` is enabled by clearing conflicting `dedupe_key` values on return to `PENDING` with an automatic `23505` `unique_violation` retry fallback (`dedupe_key = NULL`) for PostgreSQL `READ COMMITTED` races, reset `retry_count = 0` and `last_error = NULL` on dedupe coalescing (`ON CONFLICT DO UPDATE` and `MemoryStore.Enqueue`), scanned `COALESCE(dedupe_key, '')` in `FetchPendingBatch`, capped publish context deadlines in `Relay` to `*event.LockedUntil` to prevent post-lease double delivery, isolated worker panic recovery per polling tick so transient `FetchPendingBatch` panics never terminate worker goroutines, precomputed SQL queries once at store construction, preserved `MarkPublished`/`MarkFailed`/`Reschedule` persistence across graceful shutdown via `context.WithoutCancel`, continued batch processing when `MarkPublished` errors occur, and restricted `MemoryStore` dedupe coalescing to `StatusPending` events.
- storage: Removed hardcoded default HMAC signing secrets from `NewMemoryStore` and `NewLocalStore` (failing closed with `ErrEmptySigningSecret` until configured), fixed `verifyPresignedURL` returning `ErrEmptySigningSecret` instead of `ErrInvalidSignature` on invalid HMAC signatures/malformed parameters/control characters, rejected `limit >= math.MaxInt64` in `WithMaxObjectBytes`/`WithLocalMaxObjectBytes` to prevent `limit+1` signed overflow, rejected ASCII control characters in `Put` `ContentType`, preserved pre-existing destinations in `ScopedStore.Promote` by falling back to hash-before-write verification instead of clobbering on checksum mismatch, verified post-`Copy` destination digests against TOCTOU mutation, hardened `LocalStore` with `os.OpenRoot` reads, locked temp-file staging confinement, non-blocking body streaming, and hard-link backup rollback on overwrite metadata rename failure.
- notifications: Wired `go-libs/urlguard` SSRF validation and `SafeDialContext` into `NewWebhookSender` and `NewSlackSender` by default (with `URLGuardOptions` override support), enforced HTTPS port `443` in `ValidateWebPushEndpoint` and added `BadgeURL`/`Data` fields to `PushPayload`, formatted Resend `From` headers with stdlib `net/mail.Address.String()` for RFC 5322 quoting, sanitized SMTP `From` against CRLF injection even when `FromName` is empty, made `NewServiceAccountTokenProvider` OAuth refresh locking context-cancelable, removed raw upstream HTTP response bodies from `ResendSender` error strings (returning typed `*ProviderError`), clamped `Retry-After` durations against integer overflow, verified 2xx response read/JSON decoding errors, shallow-cloned custom `HTTPClient` instances with redirects disabled when `CheckRedirect` is nil, fixed `math.MinInt64` timestamp overflow bypass in `StandardWebhookVerifier.Verify`, capped evaluated signatures and joined multi-header signature values in `VerifyHeaders`, and cached `DefaultTimezone` `*time.Location` inside `QuietHours`.
- scheduler: Prevented `MemoryLeaseStore.Renew` from resurrecting expired leases, anchored lease deadlines to pre-`TryAcquire` timestamps with a deadline watchdog (`time.AfterFunc`) canceling `jobCtx` at `LeaseTTL` even when `Renew` hangs or the `LeaseStore` does not implement `LeaseRenewer`, bounded every `Renew` call with `context.WithDeadline`, and guarded `WithJitter(math.MaxInt64)` and `job.Interval + jitter` against signed `int64` overflow panics and negative busy-spins.

### Deprecated
- audit: Deprecated `audit.NewPGRecorder` since `v0.14.0` (remove in `>= v0.16.0`); use `github.com/abeta-dev/go-app-kit/audit/pgstore.NewRecorder` instead.
- outbox: Deprecated `outbox.NewPGStore` since `v0.14.0` (remove in `>= v0.16.0`); use `github.com/abeta-dev/go-app-kit/outbox/pgstore.NewStore` instead.

### Changed
- dependencies: Upgraded companion dependencies in `go.mod` to `github.com/abeta-dev/go-libs v0.12.0` (55 foundational packages) and `github.com/abeta-dev/go-fintech-india v0.10.0` (26 domain files, ITA 1961 ↔ ITA 2025 `taxref` concordance).
- governance: Registered `audit/pgstore` and `outbox/pgstore` adapter subpackages across `scripts/check_leaf_imports.sh`, `scripts/check_docs_guardrails.sh`, `scripts/check_version.sh`, `.github/CODEOWNERS`, and `.github/module-agents.json`, and updated dependency truth pins to `go-libs v0.12.0` and `go-fintech-india v0.10.0`.

### Documentation
- docs: Regenerated `docs/CODEGRAPH.md` across all 10 core packages, 2 adapter subpackages (`audit/pgstore`, `outbox/pgstore`), and `examples/invoice_service` (`627` exported `file:line` AST symbols) and synchronized `README.md`, `AGENTS.md`, `SECURITY.md` (`0.14.x` Active / Current), `CONTRIBUTING.md`, `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/VERSIONING.md`, `docs/index.html`, `llms.txt`, `docs/llms.txt`, package READMEs, skills, and Copilot instructions to `v0.14.0`.

## [0.13.0] - 2026-12-16

### Added
- audit: Added cryptographic hash-chain tamper verification (`ChainVerification`, `ResolveEventHashes`, `VerifyChain`, `ErrEmptyHash`, `ErrPrevHashMismatch`, `ErrHashMismatch`) supporting constant-time link and SHA-256 digest verification against `ComputeHash`, JSONB `metadata` fallback rehydration (`prev_hash` and `hash`), and paginated chain continuation via `initialPrevHash`.
- dataport: Added generic CSV data-migration and staged ingestion engine built atop `go-libs/csvimport` and `go-libs/fsm` (`Status`, `StatusDryRun`, `StatusCommitted`, `StatusRolledBack`, `ActionCommit`, `ActionRollback`, `NewLifecycleMachine`, `RowException`, `Job`, `DryRunOptions`, `DryRunResult`, `CommitOptions`, `RowValidator`, `CommitFunc`, `RollbackFunc`, `JobStore`, `MemoryJobStore`, `NewMemoryJobStore`, `EngineOption`, `WithClock`, `WithIDGenerator`, `Engine`, `NewEngine`, `DryRun`, `Commit`, `Rollback`, `ErrJobNotFound`, `ErrInvalidTransition`, `ErrNoValidRows`, `ErrHasRowExceptions`, `ErrInvalidDataset`, `ErrInvalidJobID`, `ErrNilStore`, `ErrNilValidator`, `ErrNilCommitter`, `ErrNilRollbacker`) with per-job concurrency serialization, defensive job cloning, and lightweight zero-database leaf-import isolation.

### Changed
- dependencies: Upgraded companion dependency `github.com/abeta-dev/go-libs` from `v0.10.0` to `v0.11.0` (53 foundational packages, updating `golang.org/x/crypto` to `v0.61.0`, `golang.org/x/sys` to `v0.51.0`, and `golang.org/x/text` to `v0.45.0`) while retaining `github.com/abeta-dev/go-fintech-india v0.9.0`.
- governance: Expanded `go-app-kit` from 9 to 10 core packages (`dataport`) and from 10 to 11 Module Code-Owner Agents (`@go-app-kit-dataport-agent` + `skills/go-app-kit-dataport/SKILL.md`), and updated dependency truth pins in `scripts/check_version.sh`, `scripts/check_leaf_imports.sh`, `.github/CODEOWNERS`, `.github/module-agents.json`, `.github/copilot-instructions.md`, `.github/agents/*.agent.md`, `.github/instructions/*.instructions.md`, and `.github/workflows/issue-triage.yml` to `go-libs v0.11.0`.

### Documentation
- docs: Regenerated `docs/CODEGRAPH.md` across all 10 core packages + `examples/invoice_service` (`520` exported `file:line` AST symbols) and synchronized `README.md`, `AGENTS.md`, `SECURITY.md` (`0.13.x` Active / Current), `CONTRIBUTING.md`, `audit/README.md`, `dataport/README.md`, `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/VERSIONING.md`, `docs/index.html`, `llms.txt`, `docs/llms.txt`, `skills/go-app-kit/SKILL.md`, `skills/go-app-kit-audit/SKILL.md`, `skills/go-app-kit-dataport/SKILL.md`, and Copilot agent instructions to `v0.13.0`.

## [0.12.0] - 2026-12-16

### Added
- notifications: Added pure standard-library direct Apple Push Notification service (APNs HTTP/2 `.p8`) sender (`APNSProductionBaseURL`, `APNSSandboxBaseURL`, `APNSConfig`, `APNSSender`, `NewAPNSSender`, `SendToToken`, `ErrInvalidAPNSConfig`) with stateless ES256 `.p8` provider JWT caching and automatic 45-minute rotation, sandbox/production routing, strict hex device-token validation, 4,096-byte APNs envelope guard (`ErrPushPayloadTooLarge`), collapse-id / expiration / priority headers, secret-redacted bounded error snippets, and automatic dead-token classification (`ErrDeviceUnregistered` on HTTP 410 or HTTP 400 invalid/unregistered device-token responses).
- notifications: Added `WithPushAPNS` option on `PushDispatcher` so `PushTransportAPNSIOS` devices fan out directly to `APNSSender` alongside `WebPushSender` and `FCMSender` with quiet-hours deferral and automatic dead-token pruning.

### Documentation
- docs: Regenerated `docs/CODEGRAPH.md` across all 9 core packages + `examples/invoice_service` (`475` exported `file:line` AST symbols) and synchronized `README.md`, `AGENTS.md`, `SECURITY.md` (`0.12.x` Active / Current), `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/VERSIONING.md`, `docs/index.html`, `llms.txt`, `docs/llms.txt`, `notifications/README.md`, `skills/go-app-kit/SKILL.md`, `skills/go-app-kit-notifications/SKILL.md`, and Copilot agent instructions to `v0.12.0`.

## [0.11.0] - 2026-12-16

### Added
- notifications: Added zero-dependency RFC 8291/8292 Web Push sender (`ChannelPush`, `MaxPushPayloadBytes`, `PushTransport`, `PushTransportWebVAPID`, `PushTransportFCMWeb`, `PushTransportFCMAndroid`, `PushTransportFCMIOS`, `PushTransportAPNSIOS`, `PushPlatform`, `PushPlatformWebDesktop`, `PushPlatformWebAndroid`, `PushPlatformWebIOSPWA`, `PushPlatformAndroid`, `PushPlatformIOS`, `PushPlatformDesktop`, `WebPushKeys`, `WebPushSubscription`, `PushDevice`, `PushAction`, `PushPayload`, `MarshalBounded`, `DefaultWebPushAllowedHosts`, `ValidateClickPath`, `ValidateWebPushEndpoint`, `GenerateVAPIDKeys`, `WebPushConfig`, `WebPushSender`, `NewWebPushSender`, `SendToSubscription`, `EncryptWebPushPayload`, `SignVAPIDHeader`, `ErrDeviceUnregistered`, `ErrPushPayloadTooLarge`, `ErrInvalidPushEndpoint`, `ErrInvalidPushSubscription`, `ErrInvalidVAPIDConfig`, `ErrInvalidClickPath`) using pure Go 1.26 standard-library ECDH P-256, HKDF SHA-256, AES-128-GCM, and ES256 VAPID signing with SSRF-guarded push endpoint validation.
- notifications: Added pure standard-library FCM HTTP v1 sender and OAuth2 service-account token provider (`FCMTokenProvider`, `FCMConfig`, `FCMSender`, `NewFCMSender`, `SendToToken`, `ServiceAccountTokenConfig`, `NewServiceAccountTokenProvider`, `ErrInvalidFCMConfig`) supporting platform-specific Android notification channels, APNs headers, webpush links, and automatic dead-token classification.
- notifications: Added multi-device push registry, dispatcher, and push-first cascade routing (`PushDeviceStore`, `MemoryPushDeviceStore`, `NewMemoryPushDeviceStore`, `UpsertDevice`, `RevokeDevice`, `ListActiveDevices`, `PushDispatchResult`, `PushDispatcher`, `PushDispatcherOption`, `WithPushQuietHours`, `WithPushClock`, `NewPushDispatcher`, `Dispatch`, `EvaluateCascadeWithPush`) supporting shared-device ownership rebinding, recipient-timezone quiet-hours deferral with high-priority bypass, and automatic dead-token revocation on permanent failure.

### Documentation
- docs: Regenerated `docs/CODEGRAPH.md` across all 9 core packages + `examples/invoice_service` (`465` exported `file:line` AST symbols) and synchronized `README.md`, `AGENTS.md`, `SECURITY.md` (`0.11.x` Active / Current), `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/VERSIONING.md`, `docs/index.html`, `llms.txt`, `docs/llms.txt`, `notifications/README.md`, `skills/go-app-kit/SKILL.md`, `skills/go-app-kit-notifications/SKILL.md`, and Copilot agent instructions to `v0.11.0`.

## [0.10.0] - 2026-12-14

### Added
- notifications: Added pure standard-library Resend HTTP API email sender (`ResendConfig`, `ResendSender`, `NewResendSender`, `ErrResendAPIKeyMissing`, `ErrResendInvalidAPIKey`, `ErrResendFromEmailMissing`, `ErrResendSubjectMissing`, `ErrResendInvalidBaseURL`) supporting strict HTTP/HTTPS origin validation, non-redirecting default client, HTML body, reply-to, idempotency key headers, attachments, and API-key-redacted bounded error snippets.
- notifications: Added recipient-timezone quiet-hours deferrer (`QuietHours`, `NewQuietHours`, `ErrInvalidQuietHours`, `IsQuiet`, `NextAllowedTime`) supporting daytime windows, overnight wrap-around windows, DST spring-forward/fall-back transitions, disabled windows, and IANA timezone fallback chains.
- notifications: Added priority failover delivery (`SendWithFallback`, `ErrEmptyFallbackChain`) on `Broker` and WhatsApp Cloud API template dispatch (`ErrInvalidTemplateParams`) via `Metadata`.
- storage: Added dual-scope public/private isolation router (`Scope`, `ScopePublic`, `ScopePrivate`, `ObjectInfo`, `ScopedOption`, `ScopedStore`, `NewScopedStore`, `WithPublicPrefix`, `WithPrivatePrefix`, `WithPublicBaseURL`, `ScopeForKey`, `PublicURL`, `ErrScopeViolation`, `ErrNilStore`, `ErrInvalidScopePrefix`, `ErrOverlappingScopePrefix`), bounded checksum-verified staged promotion (`Promote`, `ErrChecksumMismatch`), and attachment-safe signed presigned download options (`PresignOptions`, `PresignGetWithOptions`, `VerifyPresignedURL`).
- export: Added `SanitizeCSVRow` and `RenderCSVBytes` helpers for row-level formula sanitization and in-memory CSV byte rendering.
- pdf: Added `WithPureGoPageNumbers` option (`Page N of M` footers), `RenderLines` plain-text PDF rendering, and safety limit sentinel (`ErrPureGoLimitExceeded`) on `PureGoRenderer`.
- consent: Added append-only purpose-scoped consent ledger folding (`LedgerDecision`, `LedgerGranted`, `LedgerWithdrawn`, `LedgerRefused`, `LedgerEntry`, `PurposePolicy`, `EffectivePurpose`, `FoldLedger`, `IsPurposeAllowed`).

### Fixed
- export: Hardened CWE-1236 CSV formula sanitization in `SanitizeCSVCell` and `trimLeadingCSVWhitespace` to strip all ASCII/Unicode control characters, Unicode whitespace, and all Unicode format (`unicode.Cf`) characters (zero-width chars, soft hyphen, BiDi marks, BOM) before checking formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, `|`, `%`), reject non-decimal `strconv.ParseFloat` bypasses (`+Inf`, `-Inf`, `+NaN`, `-NaN`, `+1_000`, `+0x1p2`), guard `nil` options/extractors in `CSVStreamer`, and strip semicolons, quotes, path separators, whitespace-padded traversal basenames, Unicode C1 controls, and BiDi overrides/isolates from `Content-Disposition` filenames in `sanitizeFilename`.
- notifications: Fixed HTML/XSS injection and CRLF header injection in `NewBrevoSender` (wrapping normalized plain-text fallback with `html.EscapeString` before `<br/>` replacement and stripping control characters from email fields), hardened `parseWhatsAppTemplateComponents` against `null`/`[null]`/mixed arrays, enforced strict HTTP/HTTPS URL validation, non-redirecting default HTTP clients (`http.ErrUseLastResponse`), strict `2xx`-only response checks, 4 KiB secret-redacted error snippets with 1 MiB response caps across `brevo.go`, `whatsapp.go`, `sms.go`, `slack.go`, and `webhook.go`, validated E.164 phone normalization (`ErrEmptyRecipients` on blank-only recipients) and WhatsApp `PhoneNumberID` path segments, protected webhook HMAC headers from custom-header clobbering/CRLF injection, and hardened `Broker` (`RegisterSender(nil)` guard, deep-cloned `SendAsync` messages for zero caller-mutation races, `ErrBrokerClosed` TOCTOU mapping, immediate stop on mid-chain context cancellation in `SendWithFallback`).
- pdf: Fixed `<header>` truncation bug and `O(N^2)` CPU/memory DoS in `PureGoRenderer` HTML section stripping via a single-pass `O(N)` tag-boundary scanner, expanded `sanitizePDFText` transliteration (`₹` → `INR `, `€` → `EUR `, `£` → `GBP `, em/en dashes, curly quotes), rejected non-finite (`NaN`/`Inf`) typography options, and enforced input-size (10 MiB) and page-count (1000 pages) DoS bounds (`ErrPureGoLimitExceeded`).
- consent: Hardened `FoldLedger` and `IsPurposeAllowed` to fail closed (`Allowed: false`, `Decision: "INVALID"`) on empty/blank `PurposePolicy.Code` (including zero-value structs) and preserve append-order precedence when equal-timestamp entries have asymmetric zero `CreatedAt`.

### Changed
- dependencies: Upgraded companion modules in `go.mod` to `github.com/abeta-dev/go-libs v0.10.0` (50 foundational packages, upgrading `golang.org/x/crypto` to `v0.60.0` and eliminating `GO-2026-7051`, plus `cryptoutil`, `fieldcrypto`, `markdownutil`, `configlayer`, and sharded `sse.Hub`) and `github.com/abeta-dev/go-fintech-india v0.9.0` (23 domain files, 318 exported symbols, adding Section 194R & FY-aware TDS thresholds across Finance Act 2025 and Income Tax Act 2025).
- governance: Configured GitHub Copilot custom agents (`.github/agents/*.agent.md`), scoped instructions (`.github/instructions/*.instructions.md`), `copilot-setup-steps.yml`, fork-safe maintainer-gated `/ai-review` (`ai-pr-review.yml`), and zero-secret `issue-triage.yml` (#51), and updated `scripts/check_version.sh`, `.github/module-agents.json`, `.github/copilot-instructions.md`, `.github/agents/*.agent.md`, and `.github/instructions/docs.instructions.md` dependency truth pins to `go-libs v0.10.0` and `go-fintech-india v0.9.0` (with `cloud-native-observability v0.6.0`).

### Documentation
- docs: Regenerated `docs/CODEGRAPH.md` across all 9 core packages + `examples/invoice_service` (`402` exported `file:line` AST symbols) and synchronized `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md` (`0.10.x` Active / Current), `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/VERSIONING.md`, `docs/index.html`, `llms.txt`, `docs/llms.txt`, package READMEs, `.github/module-agents.json`, `.github/CODEOWNERS`, and Agent Skills to `v0.10.0`.

## [0.9.3] - 2026-12-14

### Changed
- dependencies: Upgraded `github.com/abeta-dev/go-libs` from `v0.7.1` to `v0.8.0` in `go.mod` (inheriting `httpclient` body-close timeout deferral, `cache` singleflight panic recovery, `hmacauth`, `deltasync`, `reverseproxy`, and expanded `loopbackguard`/`piimask`/`sse` primitives) and bumped SHA-pinned `github/codeql-action` workflows to `v4.39.6`.
- governance: Updated `scripts/check_version.sh` and `.github/module-agents.json` dependency truth pins to `github.com/abeta-dev/go-libs v0.8.0`.

### Documentation
- docs: Synchronized `README.md`, `AGENTS.md`, `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/CODEGRAPH.md`, `docs/VERSIONING.md`, `docs/index.html`, `llms.txt`, and `docs/llms.txt` to `v0.9.3`.

## [0.9.2] - 2026-12-10

### Changed
- dependencies: Upgraded companion modules in `go.mod` from `v0.6.0` to `github.com/abeta-dev/go-libs v0.7.1` and `github.com/abeta-dev/go-fintech-india v0.7.1` (inheriting the SSE `text/event-stream` compression fix and updated OpenTelemetry `v1.48.0` transitive stack).
- ci: Modernized `scripts/verify_release_baseline.sh` and `docs/RELEASE_BASELINE.md` for the `abeta-dev` namespace to dynamically verify the latest published release, `go.mod`-pinned companion dependencies, `proxy.golang.org` + `sum.golang.org` integrity, and an isolated `GOWORK=off` consumer build while preserving historical `v0.2.1`/`v0.3.0` git tag immutability checks (#45).
- governance: Hardened `scripts/check_docs_guardrails.sh` to enforce `SECURITY.md` active minor-series parity (`0.9.x`), single-version companion consistency across canonical docs and `docs/index.html`, and live `// Deprecated: Since vX.Y.Z` documentation synchronization on every PR.

### Documentation
- docs: Updated `SECURITY.md` supported series to `0.9.x`, fixed the `go-fintech-india` spotlight card in `docs/index.html` (`v0.7.1`), aligned `WkhtmlRenderer` deprecation citations to `v0.8.0` across `README.md`, `docs/ARCHITECTURE.md`, `llms.txt`, and `docs/llms.txt`, listed all 9 core packages in `llms.txt`, and synchronized all canonical docs, skills, `.github/module-agents.json`, and portal to `v0.9.2`.

## [0.9.1] - 2026-12-10

### Changed
- governance: Added Bash 3.2-compatible `scripts/check_docs_guardrails.sh` (invoked automatically by `scripts/check_version.sh` on every PR) enforcing byte-for-byte `llms.txt` ↔ `docs/llms.txt` parity, zero hardcoded local paths across all tracked files, `vX.Y.Z` lock-step across canonical docs/portal, and live 9-core-package parity across `skills/go-app-kit-*/SKILL.md`, `.github/CODEOWNERS`, `.github/module-agents.json`, `scripts/check_leaf_imports.sh`, and `docs/CODEGRAPH.md`.

### Documentation
- docs: Synchronized `CONTRIBUTING.md`, `.github/PULL_REQUEST_TEMPLATE.md`, `AGENTS.md`, `README.md`, `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/CODEGRAPH.md`, `docs/VERSIONING.md`, `docs/index.html`, `llms.txt`, and `docs/llms.txt` to `v0.9.1`.

## [0.9.0] - 2026-12-09

### Added
- notifications: Added 24-hour customer-service-window message cascade router (`ChannelWhatsAppSession`, `ChannelWhatsAppTemplate`, `ChannelDLTSMS`, `ServiceWindow`, `CascadePolicy`, `CascadeDecision`, `EvaluateCascade`).
- consent: Added broadcast acknowledgement and digital consent ledger primitives (`Decision`, `DecisionAcknowledged`, `DecisionConsented`, `DecisionDeclined`, `ValidateDecision`, `Receipt`, `Option`, `WithID`, `WithRemarks`, `WithIPHash`, `WithRecordedAt`, `NewReceipt`, `HashIP`, `Summary`, `Summarize`).
- expirywatch: Added zero-dependency document, certificate, and license expiry evaluator (`Status`, `StatusVerified`, `StatusExpiring`, `StatusExpired`, `StatusPending`, `Item`, `EvaluatedItem`, `Alert`, `Report`, `Evaluate`).

### Changed
- dependencies: Updated companion modules to `github.com/abeta-dev/go-libs v0.6.0`, `github.com/abeta-dev/go-fintech-india v0.6.0`, and `github.com/SebastiaanKlippert/go-wkhtmltopdf v1.9.4`, and bumped SHA-pinned GitHub Actions across workflows.
- governance: Expanded `go-app-kit` from 7 to 9 core packages (`outbox`, `pdf`, `notifications`, `audit`, `export`, `storage`, `scheduler`, `expirywatch`, `consent`) and from 8 to 10 Module Code-Owner Agents (`@go-app-kit-expirywatch-agent`, `@go-app-kit-consent-agent`) with dedicated Agent Skills (`skills/go-app-kit-expirywatch/SKILL.md`, `skills/go-app-kit-consent/SKILL.md`), isolated leaf-import verification (`scripts/check_leaf_imports.sh`), and `scripts/check_version.sh` enforcement.

### Documentation
- portal: Regenerated `docs/CODEGRAPH.md` across all 9 packages + `examples/invoice_service` (330+ exported `file:line` AST symbol coordinates), updated `AGENTS.md`, `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/VERSIONING.md`, `README.md`, `llms.txt`, `docs/llms.txt`, `skills/*/SKILL.md`, and `/impeccable`-audited `docs/index.html` to `v0.9.0`.

## [0.8.1] - 2026-11-29

### Documentation
- governance: Added the mandatory 6-step AI agent grounding order in `AGENTS.md`, plus `docs/ARCHITECTURE.md` (7-package zero-cross-sibling dependency isolation blueprint), `docs/FLOWS.md` (outbox lease fencing, Chromium/pure-Go PDF, atomic `LocalStore`, OS `flock` `FileLeaseStore`, notifications, audit, and export flows), and `docs/CODEGRAPH.md` (deterministic AST dependency DAG and 302 exported `file:line` symbol coordinates).
- portal: Completed `/impeccable` accessibility and coverage polish on `docs/index.html` (added WCAG 2.4.1 keyboard `skip-link`, `aria-hidden="true"` on decorative navigation graphics, direct grounding links, and Abeta Go Ecosystem version sync) and synchronized `README.md`, `llms.txt`, `docs/llms.txt`, and `docs/VERSIONING.md` to `v0.8.1`.

## [0.8.0] - 2026-04-15

### Added
- scheduler: Added local OS flock and PID-file lease store for single-machine cross-process mutual exclusion across desktop apps, CLI tools, and system daemons (`FileLeaseStore`, `NewFileLeaseStore`, `FileLeaseOption`, `WithFileLeaseMode`, `WithFileLeaseDirMode`, `WithFileLeasePID`, `WithProcessAliveChecker`, `LockFilePath`, `Close`, `ErrInvalidLockDir`, `ErrInvalidFileMode`).
- storage: Added local atomic filesystem object store using sibling temp-file streaming, fsync, atomic rename, and owner-only 0600 permissions (`LocalStore`, `NewLocalStore`, `LocalOption`, `WithLocalMaxObjectBytes`, `WithLocalBaseURL`, `WithLocalSigningSecret`, `WithLocalClock`, `WithFilePerm`, `WithDirPerm`, `RootDir`, `ErrInvalidRootDir`, `ErrInvalidFileMode`).
- pdf: Added modern headless Chromium and zero-dependency pure-Go PDF 1.4 renderers behind the existing `Renderer` interface (`ChromiumRenderer`, `NewChromiumRenderer`, `ChromiumOption`, `ChromiumCommandRunner`, `WithChromiumBinary`, `WithChromiumExtraArgs`, `WithChromiumMaxConcurrency`, `WithChromiumNoSandbox`, `WithChromiumCommandRunner`, `FindChromiumBinary`, `ErrChromiumNotFound`, `ErrInvalidPDFOutput`, `PureGoRenderer`, `NewPureGoRenderer`, `PureGoOption`, `WithPureGoFontSize`, `WithPureGoLineHeight`).

### Deprecated
- pdf: Marked `WkhtmlRenderer` and `NewWkhtmlRenderer` deprecated since `v0.8.0` (remove in `>= v0.10.0`) under the strict `N + 2` minor-release deprecation contract in favor of `NewChromiumRenderer` and `NewPureGoRenderer`.

### Changed
- docs: Synchronized `README.md`, `AGENTS.md`, `llms.txt`, `docs/llms.txt`, `docs/VERSIONING.md`, `docs/index.html`, package READMEs, `.github/module-agents.json`, and Agent Skills (`go-app-kit`, `go-app-kit-scheduler`, `go-app-kit-storage`, `go-app-kit-pdf`) for `v0.8.0` while maintaining `100.0%` statement coverage and zero new external dependencies.

## [0.7.0] - 2026-04-12

### Added
- storage: Added zero-leak object storage and HMAC-SHA256 presigned URL engine (`Store`, `MemoryStore`, `NewMemoryStore`, `ObjectMeta`, `PutInput`, `PresignedURL`, `Option`, `WithMaxObjectBytes`, `WithBaseURL`, `WithSigningSecret`, `WithClock`, `ValidateKey`, `VerifyPresignedURL`, `ErrInvalidKey`, `ErrObjectNotFound`, `ErrObjectTooLarge`, `ErrEmptyContentType`, `ErrInvalidExpiry`, `ErrInvalidBaseURL`, `ErrEmptySigningSecret`).
- scheduler: Added distributed lease-fenced periodic job scheduler with panic recovery and graceful draining (`Scheduler`, `NewScheduler`, `JobConfig`, `JobFunc`, `LeaseStore`, `MemoryLeaseStore`, `NewMemoryLeaseStore`, `Option`, `WithClock`, `WithErrorHandler`, `Register`, `RunOnce`, `Start`, `TryAcquire`, `Release`, `ErrInvalidJobName`, `ErrNilJobFunc`, `ErrInvalidInterval`, `ErrInvalidLeaseTTL`, `ErrDuplicateJob`, `ErrNilLeaseStore`, `ErrEmptyNodeID`).

### Changed
- governance: Expanded `go-app-kit` from 5 to 7 core packages (`outbox`, `pdf`, `notifications`, `audit`, `export`, `storage`, `scheduler`) and from 6 to 8 Module Code-Owner Agents (`@go-app-kit-storage-agent`, `@go-app-kit-scheduler-agent`) with dedicated Agent Skills (`skills/go-app-kit-storage/SKILL.md`, `skills/go-app-kit-scheduler/SKILL.md`) and isolated leaf-import verification (`scripts/check_leaf_imports.sh`).

## [0.6.0] - 2026-11-21

### Added
- export: Added `StreamHTTPCompressed` and `NegotiateEncoding` for RFC 9110 HTTP content negotiation with pooled Brotli and Gzip CSV response compression.

### Changed
- dependencies: Pinned official companion dependencies `github.com/abeta-dev/go-libs v0.4.0` and `github.com/abeta-dev/go-fintech-india v0.3.0` in `go.mod` and `scripts/check_version.sh`.
- docs: Added `llms.txt` and `docs/llms.txt` AI discovery index and Abeta Go Ecosystem cross-repository navigation across `README.md` and `docs/index.html`.
- security: Added SHA-pinned CodeQL (`.github/workflows/codeql.yml`) and OpenSSF Scorecard (`.github/workflows/scorecard.yml`) workflows and SHA-pinned `pages.yml`.
- governance: Added the 6 Module Code-Owner Agents (`.github/CODEOWNERS`, `.github/module-agents.json`, `scripts/module_agent_review.sh`, `.github/workflows/module-agent-review.yml`) with automated scoped testing, 100.0% statement coverage enforcement, and live Multi-Skill (`/impeccable`, `@uncle-bob-craft`, `@effective-agent-skills`, `@security-auditor`) GitHub Actions PR review.

## [0.5.0] - 2026-11-05

### Added
- audit: Added tamper-evident SHA-256 hash chaining (`ComputeHash`, `PrevHash`, `Hash`) on `Event` and `NewPGRecorder`.
- notifications: Added `TemplateID` field on `SMSConfig` for Indian DLT template ID injection alongside per-message `template_id` metadata override.
- examples/invoice_service: Added `ExportInvoicesCSV` on `InvoiceService` demonstrating HTTP streaming CSV export of `InvoiceRequest` records with `StreamHTTP`.

### Changed
- module: Migrated canonical Go module path to lowercase `github.com/abeta-dev/go-app-kit` (`v0.5.0`) and companion dependencies (`github.com/abeta-dev/go-libs`, `github.com/abeta-dev/go-fintech-india`) across `go.mod`, packages, examples, scripts, workflows, documentation, and agent skills.
- tests: Achieved **100.0% statement coverage** across all 5 core packages (`audit`, `export`, `notifications`, `outbox`, `pdf`) and `examples/invoice_service`, enforced via `./scripts/check_coverage.sh`.
- security: Added `./scripts/check_secrets.sh` (TruffleHog verified-secret scanning + deterministic credential pattern gate) wired into `./scripts/check_version.sh` and CI (`test` and `docs-match-tree`), and bumped `actions/upload-artifact` to `v7.0.2` and `actions/download-artifact` to `v8.0.2`.

### Fixed
- export: Sanitized `Content-Disposition` filename in `StreamHTTP` against CRLF/header-injection and path-traversal characters, and added `X-Content-Type-Options: nosniff`.
- outbox: Hardened `BackoffWithJitter` against bit-shift overflow for `attempt > 30` and `base * factor` int64 overflow.

## [0.4.3] - 2026-11-05

### Changed
- docs: Added portable multi-model `AGENTS.md` router and 6 modular Agent Skills (`skills/go-app-kit`, `skills/go-app-kit-outbox`, `skills/go-app-kit-pdf`, `skills/go-app-kit-notifications`, `skills/go-app-kit-audit`, `skills/go-app-kit-export`) with updated README and documentation portal references.

## [0.4.2] - 2026-10-01

### Added
- export: Added `StreamHTTP` in `http.go` for streaming CSV records directly to `http.ResponseWriter` or Gin `c.Writer` with automatic UTF-8 BOM, Windows CRLF line endings, and cache-prevention headers.
- notifications: Added `NewWhatsAppSender` and `WhatsAppConfig` in `whatsapp.go` integrating with Meta WhatsApp Cloud API v20+ with Bearer authorization and simulated testing mode.
- notifications: Added `NewSMSSender` and `SMSConfig` in `sms.go` implementing Indian DLT-compliant transactional SMS gateway dispatch with Principal Entity ID (`pe_id`) and approved sender headers.
- notifications: Added `ChannelWhatsApp` and `ChannelSMS` enum constants in `types.go`.

## [0.4.1] - 2026-09-24

### Changed
- ci: Bumped GitHub Actions dependencies across all workflows (`actions/checkout` v7.0.1, `dorny/paths-filter` v4.0.3, `actions/setup-go` v7.0.0, `actions/upload-artifact` v7.0.1, `actions/configure-pages` v6, `actions/upload-pages-artifact` v5, `actions/deploy-pages` v5, `actions/download-artifact` v8.0.1).
- docs: Updated interactive documentation portal and release references to `v0.4.1`.

## [0.4.0] - 2026-09-20

### Removed
- india: Discontinued deprecated backward-compatibility façade. Canonical statutory Indian primitives (GSTIN, PAN, Aadhaar Verhoeff D5, IFSC, Money) should be imported directly from `github.com/abeta-dev/go-fintech-india`.

### Changed
- examples/invoice_service: Migrated reference billing pipeline to import `github.com/abeta-dev/go-fintech-india` directly.
- docs: Refactored documentation portal, architecture diagrams, and README to showcase the 5 core enterprise application infrastructure packages (outbox, pdf, notifications, audit, export) and direct companion composition with `go-fintech-india`.

## [0.3.2] - 2026-09-18

### Changed
- release: Reconciled release baseline following v0.3.1 truth-gate trip; published monotonic v0.3.2.
- dependencies: Bumped `github.com/abeta-dev/go-libs` to `v0.3.0`.
- outbox: Added `TypeMap()` implementation to test `mockRows` for pgx/v5 5.11.0 compatibility.
- tooling: Added `scripts/check_tag_readiness.sh`, `scripts/git-hooks/pre-push`, and `make tag-release` to structurally prevent untracked changelog releases.

## [0.3.1] - 2026-09-17

### Changed
- ci: Replace all Bash 4+ `mapfile`/`readarray` built-ins with POSIX/Bash 3.2-compatible `while IFS= read -r` array loops in `scripts/check_version.sh` and `scripts/check_coverage.sh`, fixing macOS CI failures.
- ci: Add `scripts/test_bash_compat.sh` — static compatibility guard integrated into CI, release workflow, and Makefile.
- release: Remove fragile zero-retry isolated consumer step from `release.yml`; replaced with `scripts/verify_release.sh` using bounded exponential backoff (up to 12 attempts, per-attempt isolated GOMODCACHE).
- release: Add `scripts/test_verify_release.sh` — unit-tests proxy retry logic, backoff timing, manifest generation, and pre-release SemVer parsing.
- ci: Add `scripts/verify_release_baseline.sh` — post-merge downstream consumer integrity check.
- docs: Add `docs/RELEASE_BASELINE.md` documenting full release procedure and version gates.

## [0.2.1] - 2026-09-17

Encapsulated PDF subprocess semaphore, india façade deprecation notice, and go-libs v0.2.1 dependency bump.

### Added
- pdf: Encapsulated instance semaphore and constructor `NewWkhtmlRenderer` for bounded wkhtmltopdf subprocess concurrency.

### Deprecated
- india: Package marked deprecated in favor of direct imports of `github.com/abeta-dev/go-fintech-india` for canonical statutory Indian primitives.

### Changed
- dependencies: Bumped `github.com/abeta-dev/go-libs` to `v0.2.1`.
- pdf: Removed package-global semaphore maps in favor of struct-encapsulated semaphore bounding on `WkhtmlRenderer`.

## [0.2.0] - 2026-09-17

Clean-slate architecture: Decoupled PDF compilation and unified statutory Indian domain engine.

### Added
- pdf: Pluggable `Renderer` interface (`Renderer`, `WithRenderer`, `ErrNoRendererAvailable`) decoupling PDF generation from mandatory host `wkhtmltopdf` binaries.
- india: Statutory validation, financial year arithmetic, and zero-allocation currency engines unified by delegating to `github.com/abeta-dev/go-fintech-india@v0.2.2`.
- outbox: PostgreSQL transactional outbox implementation with `SELECT FOR UPDATE SKIP LOCKED` lease fencing.

### Changed
- dependencies: Upgraded `github.com/abeta-dev/go-fintech-india` to `v0.2.2` with zero-allocation `AppendINR`.

## [0.1.0] - 2026-09-15

Initial public release. Production-grade enterprise application and domain accelerator kit for Go.

Clean-slate architecture: No backward compatibility preserved. Statutory Indian validation engines unified under github.com/abeta-dev/go-fintech-india@v0.1.0, and deprecated interfaces dropped, as no external developers are actively consuming pre-release revisions.

### Added
- audit: Structured PostgreSQL audit trail with append-only partitioning, trigger DDL, and JSON state diffing (`Recorder`, `Event`, `PGRecorder`).
- export: Streaming CSV export with Excel UTF-8 BOM, cell formula injection escaping (`=,+,-,@`), and batch flushing (`StreamWriter`, `ExportConfig`).
- india: Statutory PAN, GSTIN (Mod-36), Aadhaar (Verhoeff D5), and IFSC validation helpers, Indian financial year calculations, and exact integer paise currency arithmetic (`Money`, `ValidatePAN`, `ValidateGSTIN`, `ValidateAadhaar`, `ValidateIFSC`).
- notifications: Multi-channel notification broker (Email, Slack, Webhook) with RFC 2047 MIME encoding, HMAC-SHA256 webhook signatures, and mandatory 5-minute replay defense (`Broker`, `EmailMessage`, `WebhookVerifier`).
- outbox: PostgreSQL transactional outbox implementation using `SELECT FOR UPDATE SKIP LOCKED`, worker relay, exponential jitter backoff, and strict lease fencing (`Store`, `NewPGStore`, `Relay`, `Event`).
- pdf: In-memory wkhtmltopdf document compilation with embedded GST invoice and payment receipt templates (`Compiler`, `InvoiceData`, `WithRenderer`).
- examples/invoice_service: Complete reference implementation demonstrating outbox relay, multi-channel notifications, GST invoice generation, and statutory Indian financial validation.

### Known limitations
- PDF generator requires a pre-installed wkhtmltopdf binary on the host system (NOT Chromium or Google Chrome).
- Outbox storage requires PostgreSQL 12+ for SKIP LOCKED concurrency support.
- Email sending uses standard net/smtp without connection pooling.

[Unreleased]: https://github.com/Abeta-dev/go-app-kit/compare/v0.28.0...HEAD
[0.28.0]: https://github.com/Abeta-dev/go-app-kit/compare/v0.27.0...v0.28.0
