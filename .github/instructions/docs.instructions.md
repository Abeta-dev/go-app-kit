---
applyTo: "{README.md,AGENTS.md,CHANGELOG.md,SECURITY.md,llms.txt,docs/**}"
---

# Documentation, `llms.txt` & Portal Synchronization Rules (`go-app-kit`)

1. **Byte-for-Byte `llms.txt` Parity**:
   - `llms.txt` and `docs/llms.txt` must remain **byte-for-byte identical** (`cmp -s llms.txt docs/llms.txt`). Whenever editing one, mirror the exact bytes to the other.
2. **Release Version & Companion Consistency**:
   - Keep the canonical release version from `CHANGELOG.md` synchronized across `README.md`, `AGENTS.md`, `llms.txt`, `docs/llms.txt`, `docs/index.html`, `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/CODEGRAPH.md`, and `docs/VERSIONING.md`.
   - Keep `SECURITY.md` aligned so only the active minor series (`0.14.x` for `v0.14.0`) is marked `Active / Current`.
   - Maintain single-version companion references across canonical docs and portal (`go-libs v0.12.0`, `go-fintech-india v0.10.0`, `cloud-native-observability v0.7.0`).
   - Keep the Go baseline strictly at **Go `1.26.0`** — never cite older Go toolchains in any `.md` file (`./scripts/check_version.sh` rejects outdated Go versions).
3. **`CHANGELOG.md` Symbol Truth Gate**:
   - `./scripts/verify_changelog_symbols.sh` verifies every backticked Go symbol under `### Added` against non-test `.go` files.
   - Place CI, workflow, documentation, agent, or dependency changes under `### Changed` or `### Fixed`, not under `### Added`.
4. **Package Count, Skills & CodeGraph Parity**:
   - Keep the live core package count (`10`) consistent across `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `docs/ARCHITECTURE.md`, `docs/FLOWS.md`, `docs/VERSIONING.md`, `llms.txt`, `docs/llms.txt`, `docs/index.html`, and `.github/PULL_REQUEST_TEMPLATE.md`.
   - Keep `skills/go-app-kit-*/SKILL.md`, `.github/CODEOWNERS`, `.github/module-agents.json`, and `docs/CODEGRAPH.md` synchronized whenever packages or exported symbols change.
5. **Path-Agnostic Hygiene**:
   - Never commit absolute machine-specific or home-directory paths anywhere in tracked Markdown, HTML, JSON, or YAML files. Use repository-relative paths or canonical GitHub URLs only.
6. **Docs Portal Quality (`/impeccable`)**:
   - Preserve semantic `<main>` landmark, CSS custom tokens (`--`), canonical `github.com/abeta-dev/go-app-kit` links, and grounding references (`AGENTS.md`, `FLOWS.md`, `CODEGRAPH.md`, `llms.txt`) in `docs/index.html`.
   - Verify `impeccable detect --json docs/index.html` returns `[]` before committing.
7. **Verification Commands**:
   - Run `./scripts/check_docs_guardrails.sh`, `./scripts/check_version.sh`, and `./scripts/check_secrets.sh` after any documentation edit.
