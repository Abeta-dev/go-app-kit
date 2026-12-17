---
name: abeta-ruthless-pr-review
description: Adversarial, zero-leniency PR review & auto-remediation harness for Abeta-dev repositories (applies identical rigor to self-PRs and external PRs across SOLID, Clean Code, DRY, cohesion, minimal footprint, performance, security, and architectural flow).
---

# Abeta Ruthless PR Review & Auto-Remediation Harness

Use this skill whenever reviewing ANY Pull Request (including your own / maintainer self-PRs) across `Abeta-dev/*` repositories. **Self-PRs receive ZERO leniency** — apply the exact same adversarial bar as a critical third-party production PR.

## 1. Mandatory Pre-Review Grounding & Stack Addon Loading

Before emitting any finding, execute the 6-step grounding order and load the repo's matching stack addon skill:

1. `AGENTS.md` → `docs/ARCHITECTURE.md` (or `docs/architecture.md`) → `docs/FLOWS.md` (or `docs/flows.md`) → repo `skills/*/SKILL.md` → `docs/CODEGRAPH.md` / `public/context-graph.json` → changed files & surrounding callers.
2. Load the matching stack-specific ruthless addon skill from `Abeta-dev/abeta-aidlc`:
   - **Go repos** (`go-libs`, `go-app-kit`, `go-fintech-india`, `sdui-bff`, `layout-engine`): `skills/abeta-review-addon-go/SKILL.md`
   - **Kotlin/KMP repo** (`kmp`): `skills/abeta-review-addon-kotlin-kmp/SKILL.md`
   - **React/TypeScript repo** (`react-libs`): `skills/abeta-review-addon-react-ts/SKILL.md`
   - **Observability repo** (`cloud-native-observability`): `skills/abeta-review-addon-observability/SKILL.md`
3. Run the deterministic static ruthless audit harness first:
   ```bash
   python3 ../abeta-aidlc/harness/ruthless_pr_audit.py --root . --base-ref origin/main --fail-on high
   ```

## 2. The 7 Ruthless Adversarial Audit Pillars

Audit EVERY changed line and its full call/data/failure flow across all 7 dimensions:

1. **Architectural & Lifecycle Flow Integrity**
   - Trace the complete request/state/failure lifecycle: input boundary → validation → lock/concurrency → side effects → persistence → recovery on partial failure → response headers/envelopes.
   - Flag partial-failure state loss (e.g., side effect succeeds, metadata save fails), uninterruptible lock waits on canceled contexts, missing rollback/idempotency guarantees, and cross-repo wire-contract drift.
2. **SOLID Principles & Clean Architecture**
   - **SRP**: Every file (`<= 750` LOC) and function (`<= 80` LOC, `<= 110` for TSX views) owns one clear responsibility.
   - **OCP**: Extensible via registries/options/interfaces rather than sprawling conditionals.
   - **LSP / ISP**: Narrow, minimal consumer-side interfaces (no fat stores or leaking transport types into domain packages).
   - **DIP**: Domain/leaf packages depend only on stdlib/abstractions, never concrete frameworks (`gin`, `pgx`, `react`, `compose`).
3. **Zero Code Repetition (DRY) & High Cohesion**
   - Actively hunt duplicated logic across sibling packages (e.g., `ginmw` vs `httpmw`), dual-package mirrors (`src/` vs `packages/`), repeated validation/normalization/sort helpers, and duplicated magic constants/error codes.
   - Prefer single-source-of-truth helpers or thin re-exports over copy-paste mirrors.
4. **Minimal Footprint & Leaf-Import Isolation**
   - Zero unnecessary transitive dependencies; enforce Depth-0 pure leaves and minimal-footprint compiled bundles (`check_leaf_imports.sh`, `npm run check:leaf-imports`, `npm run check:size`).
   - Keep public API surfaces lean, coherent, and free of redundant exported types/wrappers.
5. **High Performance & Resource Bounds**
   - Eliminate avoidable hot-path allocations (hoist `strings.NewReplacer`/`regexp.MustCompile`, use stack buffers, single-pass byte scans, `slices.SortFunc`, `sb.Grow`).
   - Reject `O(N^2)` scans, linear `Object.entries` key lookups, STW pauses (`runtime.ReadMemStats` in HTTP handlers), unbounded in-memory caches/goroutines, and un-`remember`ed Compose allocations.
6. **Security, Accessibility & Edge Cases**
   - Fail-closed authorization/defaults, multi-level URL/path traversal (`%25`/`%2e`/`%2f`/`%5c`/`%00`), prototype pollution guards, constant-time comparisons, RFC 3339 date/int64 overflow/rounding boundaries, WCAG 2.2 AA (`role="status"`, `aria-live="polite"`, `>= 44px`/`48dp` targets), SSR hydration determinism, and zero local paths or secrets.
7. **Truth Gates, Docs, CodeGraph & Coverage Parity**
   - `100.0%` statement coverage on Go repos, zero linter warnings (`golangci-lint`, `eslint --max-warnings 0`, `detekt`), `promtool` firing + non-firing boundary tests, synchronized `CHANGELOG.md`, `docs/CODEGRAPH.md`, `llms.txt` ↔ `docs/llms.txt`, and `skills/*/SKILL.md`.

## 3. Severity Taxonomy & Closed-Loop Auto-Remediation

Classify every finding strictly:
- **`[BLOCKING]`**: Correctness/security bug, data loss, race/deadlock, leaf-DAG/wire-parity violation, secret/local-path leak, or broken CI truth gate.
- **`[HIGH]`**: Multi-line DRY duplication across packages/files, hot-path allocation/STW/O(N) regression, missing edge-case validation, or accessibility violation.
- **`[MEDIUM]`**: Cohesion/SRP bloat (`> 80` LOC functions, `> 750` LOC files, high cognitive complexity), minor repetition, or missing boundary test.
- **`[LOW]`**: Idiomatic modernization (`slices.SortFunc`, `omitzero`, doc precision).

**Auto-Remediation Closure Loop (on self-PRs / authorized branches):**
1. Audit → list every `[BLOCKING]` / `[HIGH]` / `[MEDIUM]` finding with exact `file:line`.
2. Fix ALL findings cleanly on the PR's `headRefName` branch (never force-push; merge updated base branches into stacked PRs).
3. Run the repo's full linter, test, coverage, leaf-import, docs/CodeGraph, and static audit harness locally.
4. Re-audit the updated diff until **0 `[BLOCKING]` and 0 `[HIGH]`** findings remain.
5. Push, confirm 100% green GitHub Actions CI, and post a review ending with `Reviewed commit: <headRefOid>` (always `event: "COMMENT"` on own PRs).
