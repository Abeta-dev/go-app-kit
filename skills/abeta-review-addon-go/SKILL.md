---
name: abeta-review-addon-go
description: Go 1.26 ruthless PR review addon skill for Abeta-dev Go repositories (go-libs, go-app-kit, go-fintech-india, sdui-bff, layout-engine). Enforces zero-alloc hot paths, SOLID/DRY, leaf-DAG isolation, concurrency cancellation, 100.0% coverage, and strict golangci-lint rules.
---

# Go 1.26 Ruthless Review Addon (`abeta-review-addon-go`)

Pair this addon with `skills/abeta-ruthless-pr-review/SKILL.md` for every Go PR across `Abeta-dev/go-libs`, `go-app-kit`, `go-fintech-india`, `sdui-bff`, and `layout-engine`.

## Go-Specific Ruthless Checklist

1. **Zero-Allocation & Low-Footprint Hot Paths**
   - Hoist `strings.NewReplacer`, `regexp.MustCompile`, static bucket/format lookup tables, and immutable `time.Date` cutoffs to package-level vars — never construct them inside request handlers or tight loops.
   - Prefer stack-allocated fixed arrays (`var buf [128]byte`) and single-pass ASCII byte scanners over `strings.ToLower` + repeated `strings.Contains` or `fmt.Sprintf` concatenation on hot paths.
   - Pre-size `strings.Builder` (`sb.Grow(...)`) and slices (`make([]T, 0, n)`), use `for i := range slice` pointer indexing for large structs, and replace `sort.Slice` with Go 1.21+ `slices.SortFunc` + `cmp.Compare`.
   - Never call STW `runtime.ReadMemStats` in HTTP scrape endpoints — use lock-free `runtime/metrics`.
2. **DRY & Cohesive Package Architecture**
   - Extract shared HTTP-adapter security logic (policy resolution, mode headers, raw-path extraction, error codes) into pure stdlib leaf packages (e.g., `impersonation`) instead of duplicating between `ginmw` and `httpmw`.
   - Use Go generics (`cloneSlice[S ~[]E, E any]`) and shared helpers (`lockAndValidateTransition`, `normalizeTenantID`, `utcDateOnly`) to eliminate boilerplate clones.
   - Enforce strict 4-tier DAG isolation and `./scripts/check_leaf_imports.sh` (Depth-0 pure leaves have 0 internal imports; minimal-footprint leaves never pull `gin`, `pgx`, or `otel`).
3. **Concurrency, Cancellation & Partial-Failure Safety**
   - Per-key locks waiting on I/O MUST be context-cancelable (1-buffered `chan struct{}` semaphore with `select` on `ctx.Done()`), never uninterruptible `sync.Mutex.Lock()` causing goroutine pile-ups.
   - Snapshot multi-counter atomic histograms via a single monotonic read (`loadHistogramCounts`) for BOTH programmatic quantiles AND Prometheus exposition.
   - When an external side effect succeeds (`commitFn`/`rollbackFn`) and metadata persistence (`store.Save`) fails, return the updated state alongside the error so callers can reconcile/compensate.
   - Bound every in-memory cache with explicit max capacity and deterministic eviction; verify `-race` clean.
4. **Go 1.24–1.26 Correctness, Statutory Precision & Security**
   - Use `json:"...,omitzero"` (never `omitempty`) for zeroable struct/array fields (`uuid.UUID`, `time.Time`).
   - Guard calendar/date serialization against RFC 3339 `[0000, 9999]` overflow and keep all money/tax arithmetic in overflow-safe `int64` paise.
   - Reject multi-level percent-encoded traversal (`%25` after decode), control characters, and null bytes fail-closed.
5. **Mandatory Linter & Coverage Pointers**
   - Enforce `.golangci.yml` with `gocognit`, `gocyclo`, `goconst`, `dupl`, `gocritic` (`diagnostic`, `style`, `performance`), `prealloc`, `perfsprint`, `nilerr`, `errorlint`, `gosec`, `bodyclose`, `noctx`, `revive`, `staticcheck`.
   - Require `100.0%` statement coverage (`./scripts/check_coverage.sh`), `0` `golangci-lint` issues, `N + 2` deprecation windows (`./scripts/check_deprecation.sh`), and synchronized `docs/CODEGRAPH.md` + `CHANGELOG.md` + `llms.txt`.
