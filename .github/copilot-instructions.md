# `go-app-kit` — GitHub Copilot Repository Instructions

`github.com/abeta-dev/go-app-kit` (`v0.22.0`, Go `1.26.0`, **100.0% statement coverage**) is a production enterprise Go application infrastructure kit with **15 independent core packages** (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`), dedicated PostgreSQL driver adapters (`audit/pgstore`, `notifications/pgstore`, `outbox/pgstore`), optional adapter submodules (`mongo`, `storage/s3`), and `examples/invoice_service`.

## 1. Mandatory 6-Step Grounding Order

Before generating, modifying, or reviewing code in this repository, follow this fixed analysis order:

1. **`AGENTS.md`** — Identify the matching package subskill, Module Code-Owner Agent, leaf-import isolation rules, and verification gates.
2. **`docs/ARCHITECTURE.md`** (and `docs/VERSIONING.md`, `docs/adr/`) — Verify Clean Architecture Ports & Adapters contracts, dependency isolation tiers, and zero cross-sibling imports.
3. **`docs/FLOWS.md`** — Trace runtime execution flows (outbox lease fencing, Chromium/pure-Go PDF pipelines, atomic `0600` `LocalStore` + HMAC presigning, OS `flock` `FileLeaseStore` scheduling, notifications, audit hash chaining, streaming CSV export).
4. **`docs/CODEGRAPH.md`** (and package subskills `skills/go-app-kit-*/SKILL.md`) — Pinpoint exact exported symbol `file:line` coordinates, DAG edges, and idiomatic usage patterns.
5. **`llms.txt`** — Confirm published API inventory, companion module versions (`go-libs v0.20.0`, `go-fintech-india v0.15.0`), and governance gates.
6. **Targeted Source Reads** — Open raw `.go`, `.sql`, or workflow files only to verify exact signatures, edge cases, and tests before editing.

## 2. Architecture & Quality Invariants

- **Go `1.26.0` Baseline**: Target Go `1.26.0` exclusively. Never add `replace` directives to `go.mod` (use a caller-owned `go.work` for local companion work). Do not recreate the removed `india` façade; import `github.com/abeta-dev/go-fintech-india` directly.
- **Clean Architecture & Leaf-Import Isolation (`./scripts/check_leaf_imports.sh`)**:
  - Zero cross-sibling imports among the 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`). Multi-package composition belongs in `examples/invoice_service`.
  - All 15 core packages (`audit`, `avscan`, `consent`, `dataport`, `expirywatch`, `export`, `lgtmclient`, `linkpreview`, `notifications`, `outbox`, `pdf`, `privacy`, `scheduler`, `storage`, `upload`) must never transitively pull `pgx`, `gin`, or `go-fintech-india`.
  - PostgreSQL adapter subpackages (`audit/pgstore`, `notifications/pgstore`, `outbox/pgstore`) may pull `pgx/v5` (importing only their parent package) and must never pull `gin` or `go-fintech-india`.
- **100.0% Coverage & Race Safety**: Maintain **100.0% statement coverage** across all 15 core packages, PostgreSQL adapter subpackages (`audit/pgstore`, `notifications/pgstore`, `outbox/pgstore`), and `examples/invoice_service` (`./scripts/check_coverage.sh`) with zero data races under `go test -race ./...`.
- **Strict `N + 2` Deprecation Policy (`./scripts/check_deprecation.sh`)**: Any deprecated exported symbol in non-test `.go` files must carry `// Deprecated: Since vX.Y.Z (remove in >= vA.B.C). Use <Replacement> instead.` with at least two minor releases before removal.
- **Static Analysis & Security**: Pass `gofmt`, `go vet ./...`, `golangci-lint run ./...` (`.golangci.yml`, v2.13.2), `govulncheck ./...`, and `./scripts/check_secrets.sh`.
- **Docs Portal & `/impeccable`**: Keep `docs/index.html` free of UI anti-patterns (`impeccable detect --json docs/index.html` must return `[]`) and preserve `<main>` landmark, CSS custom tokens (`--`), and canonical URLs.
- **Docs, `llms.txt` & Path-Agnostic Parity (`./scripts/check_docs_guardrails.sh`)**: Keep `llms.txt` and `docs/llms.txt` **byte-for-byte identical**, keep release version references synchronized across canonical docs, and never commit machine-specific or home-directory paths in tracked files.

## 3. Custom Agents & Path-Scoped Instructions

- **Scoped Instructions** (`.github/instructions/`):
  - `go.instructions.md` (`**/*.go`) — Go `1.26.0`, Clean Architecture, concurrency, security, coverage, and linting rules.
  - `docs.instructions.md` (`{README.md,AGENTS.md,CHANGELOG.md,SECURITY.md,llms.txt,docs/**}`) — Docs, `llms.txt` parity, `SECURITY.md`, `CHANGELOG.md` symbol check, and `/impeccable` rules.
  - `workflows.instructions.md` (`.github/workflows/**`) — SHA pinning, Node 24 enforcement, least-privilege permissions, and script-injection hardening.
- **Custom Agents** (`.github/agents/`):
  - `pr-reviewer` (read-only PR review against all architecture, concurrency, security, and docs gates)
  - `security-auditor` (read-only Go security, supply-chain, and GitHub Actions hardening audit)
  - `docs-sync` (documentation, `llms.txt`, `CODEGRAPH.md`, `skills/*/SKILL.md`, and `docs/index.html` synchronization)
  - `go-module-engineer` (end-to-end Go `1.26.0` package implementation and full truth-gate verification)

## 4. Mandatory Pre-Commit Verification Commands

```bash
./scripts/test_bash_compat.sh
./scripts/check_secrets.sh
./scripts/check_leaf_imports.sh
./scripts/check_deprecation.sh
./scripts/check_docs_guardrails.sh
./scripts/check_version.sh
./scripts/check_coverage.sh
./scripts/module_agent_review.sh --base origin/main --head HEAD
go test -race ./...
golangci-lint run ./...
```
