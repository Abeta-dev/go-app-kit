---
applyTo: "**/*.go"
---

# Go `1.26.0` Implementation & Review Rules (`go-app-kit`)

1. **Grounding Before Editing**:
   - Follow `AGENTS.md` → `docs/ARCHITECTURE.md` → `docs/FLOWS.md` → matching `skills/go-app-kit-<pkg>/SKILL.md` → `docs/CODEGRAPH.md` → targeted `.go` source reads.
2. **Ports & Adapters + Leaf-Import Isolation**:
   - Keep each of the 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`) strictly independent with **zero cross-sibling imports** (`./scripts/check_leaf_imports.sh`).
   - All 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`) must never import or transitively pull `github.com/jackc/pgx`, `github.com/gin-gonic/gin`, or `github.com/abeta-dev/go-fintech-india`.
   - PostgreSQL adapter subpackages (`audit/pgstore`, `notifications/pgstore`, `outbox/pgstore`) may depend on `pgx/v5` only; never import `gin` or `go-fintech-india`.
   - Multi-package composition belongs in `examples/invoice_service`.
3. **Concurrency, Resource Hygiene & Context Discipline**:
   - Pass `context.Context` as the first parameter for I/O, network, database, or subprocess operations (`noctx`, `context-as-argument`).
   - Guarantee zero data races under `go test -race ./...`, drain in-flight goroutines cleanly on `Close()` / context cancellation, close HTTP response bodies (`bodyclose`), and reset pooled writers with `io.Discard` before returning to `sync.Pool`.
4. **Domain Security Invariants**:
   - `outbox` / `audit`: Validate dynamic SQL table/schema identifiers against `^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$`; preserve UUID `lease_token` fencing, overflow-safe backoff, and SHA-256 hash chaining.
   - `pdf`: Keep `EnableLocalFileAccess` disabled by default (`false`) and maintain ephemeral loopback HTTP isolation for `ChromiumRenderer`; keep templates auto-escaped via `html/template`.
   - `notifications`: Use constant-time signature checks (`crypto/subtle.ConstantTimeCompare`) and enforce webhook timestamp replay windows.
   - `export`: Keep CSV formula-injection escaping (`=`, `+`, `-`, `@`, `\t`, `\r`) enabled by default and sanitize `Content-Disposition` filenames against CRLF and path traversal.
   - `storage` / `scheduler`: Enforce strict `ValidateKey` traversal checks, bounded `io.LimitReader` size limits, atomic sibling temp-file + `0600` + `fsync` + `os.Rename` writes, constant-time HMAC presign verification, and OS `flock` + `0600` PID lease fencing.
   - `consent`: Never store raw client IP addresses; store salted SHA-256 hashes via `HashIP`.
   - `dataport`: Enforce `NewLifecycleMachine` FSM transitions (`dry_run -> committed -> rolled_back`), serialize concurrent transitions per job ID, and deep-clone mutable job slices/timestamps in `MemoryJobStore`.
   - `avscan`: Fail closed by default (`WithFailOpen(false)`), never fail open on `ErrInfected`, `ErrMaxSizeExceeded`, `ErrInvalidResponse`, or `ctx.Err()`, cap stream/response sizes, and cancel in-flight sockets via `context.AfterFunc`.
   - `linkpreview`: Enforce `urlguard.Validate`, `urlguard.SafeDialContext`, `urlguard.SafeCheckRedirect`, single-label hostname rejection, redirect credential stripping, bounded `</head>` reads, and extracted URL re-validation (`http`/`https` only).
   - `lgtmclient`: Validate all non-empty endpoints via `go-libs/urlguard` by default (`WithAllowPrivateNetworks(true)` opt-in for private/loopback/single-label clusters), block HTTP redirects, bound response/procfs reads, coalesce `ProbeStack` with singleflight + TTL cache, and redact credentials/URLs from errors.
   - `upload`: Enforce non-overlapping non-public staging/final/quarantine prefixes, `QuarantineCacheControl` (`"private, no-store"`), R2-safe POST/PUT presigning fallback, bounded `go-libs/fileguard` verification, fail-closed owner/tenant binding on `Complete`, constant-time SHA-256 verification across promotion and tail-drained `ScanWorker` scans, and fail-closed `LegalHoldChecker` enforcement in `GCWorker`.
   - `privacy`: Enforce fail-closed secret-leak JSON auditing (`ErrSecretLeakDetected` without echoing secret values), hard `MaxBytes` bounds (`ErrExportTooLarge`), and fail-closed `LegalHoldChecker` evaluation (`ErrLegalHoldActive` on `held=true` or checker error) before any mutating `ErasureStep` executes.
5. **Strict `N + 2` Deprecation Window**:
   - Format all deprecations in non-test `.go` files as:
     `// Deprecated: Since vX.Y.Z (remove in >= vA.B.C). Use <Replacement> instead.`
   - Never remove a deprecated symbol until the target version reaches `>= vA.B.C` (`./scripts/check_deprecation.sh`).
6. **Linting, Formatting & 100.0% Coverage**:
   - Format with `gofmt`, wrap errors with `%w` (`errorlint`), keep cyclomatic complexity `<= 15` (`gocyclo`), and pass `go vet ./...` and `golangci-lint run ./...` (`.golangci.yml`).
   - Maintain **100.0% statement coverage** across all 15 core packages, PostgreSQL adapter subpackages (`audit/pgstore`, `notifications/pgstore`, `outbox/pgstore`), and `examples/invoice_service` (`./scripts/check_coverage.sh`), updating `README.md` coverage metrics only if measured totals change.
   - Never add `replace` directives to `go.mod`.
