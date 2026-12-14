---
applyTo: ".github/workflows/**"
---

# GitHub Actions Workflow Security & Hygiene Rules (`go-app-kit`)

1. **Supply-Chain Pinning & Node 24 Runtime**:
   - Pin every third-party `uses:` action to an immutable **40-character commit SHA** with a version tag comment (e.g., `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`). Enforced automatically by `./scripts/module_agent_review.sh`.
   - Set `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true` in top-level `env:` of every workflow file.
   - Verify downloaded release binaries and archives against pinned SHA-256 digests (`sha256sum -c`) before executing; never pipe `curl` directly to `sh`/`bash`.
2. **Least-Privilege Permissions & Credential Isolation**:
   - Declare top-level `permissions: { contents: read }` (or minimal read-only scope) and grant write scopes only on the narrowest job that requires them.
   - Pass `persist-credentials: false` on `actions/checkout` steps whenever git push credentials are not required.
3. **Zero Script Injection (CodeQL / OpenSSF Scorecard)**:
   - Never interpolate untrusted expression values (`github.event.*`, `github.head_ref`, `inputs.*`) directly inside `run:` shell or Python scripts.
   - Always bind values through step `env:` variables and read them safely from the process environment (with strict validation such as numeric regex checks for PR/issue numbers).
4. **Fork-Safe Privileged Triggers (CVE-2026-54316 Hardening)**:
   - In `issue_comment` or `pull_request_target` workflows, **never** check out untrusted PR or fork code (`head.sha` / `head.ref`). Check out trusted `main` only and fetch PR metadata/diffs read-only via the GitHub API.
   - Gate comment-triggered workflows strictly to repository maintainers (`OWNER`, `MEMBER`, `COLLABORATOR`) and double-verify collaborator permission (`admin` or `write`) via `gh api repos/${GITHUB_REPOSITORY}/collaborators/${ACTOR}/permission` before executing privileged steps or reading secrets.
   - Wrap untrusted PR titles, bodies, filenames, and diffs in explicit XML delimiter tags (`<UNTRUSTED_PR_DATA>...</UNTRUSTED_PR_DATA>`) with prompt-injection resistance when invoking LLMs, and never allow AI review workflows to auto-approve or auto-merge PRs.
5. **Fork Compatibility & Graceful Degradation**:
   - Workflows must never hardcode owner/repo slugs where `GITHUB_REPOSITORY` can be used dynamically.
   - Optional secret-backed workflows must degrade cleanly (post a helpful setup note and exit `0`) when API keys are unconfigured on forks.
6. **Validation Before Commit**:
   - Validate every workflow with `yamllint` (`.yamllint`) and Python `yaml.safe_load`.
   - Confirm zero `${{ github.event.` or `${{ github.head_ref` interpolations inside `run:` blocks and pass `./scripts/module_agent_review.sh` and `./scripts/check_secrets.sh`.
