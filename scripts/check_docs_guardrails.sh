#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Automated PR Documentation, llms.txt, CodeGraph & Path-Agnostic Guardrails
#
# Enforced automatically on every PR via scripts/check_version.sh (CI,
# Module Code-Owner Agent Review, and Release workflows).
# Strictly Bash 3.2 compatible.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

FAILED=0
fail_guard() {
  echo "❌ [PR Guardrail] $*" >&2
  FAILED=1
}

echo "========================================================"
echo "🛡️ Verifying PR Docs, llms.txt, CodeGraph & Path Guardrails"
echo "========================================================"

# 1. Extract canonical release version from CHANGELOG.md
SEMVER_PATTERN='[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?'
EXPECTED_VER="$(sed -n -E "s/^## \[(${SEMVER_PATTERN})\].*/\1/p" CHANGELOG.md | head -n1)"
if [ -z "${EXPECTED_VER}" ]; then
  fail_guard "Could not determine release version from CHANGELOG.md"
  exit 1
fi
echo "   - Canonical version: v${EXPECTED_VER}"

# 2. Byte-for-byte llms.txt <-> docs/llms.txt parity
if [ ! -s "llms.txt" ] || [ ! -s "docs/llms.txt" ]; then
  fail_guard "Both llms.txt and docs/llms.txt must exist and be non-empty"
elif ! cmp -s "llms.txt" "docs/llms.txt"; then
  fail_guard "llms.txt and docs/llms.txt have drifted! Keep them byte-for-byte identical."
else
  echo "   - llms.txt <-> docs/llms.txt parity: identical ✅"
fi

# 3. Zero machine-specific / hardcoded local paths across all tracked files
LOCAL_PATH_REGEX='(/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:[\\/]Users[\\/]|~/Documents|~/Downloads)'
LOCAL_PATH_HITS=""
while IFS= read -r tracked_file; do
  [ -f "${tracked_file}" ] || continue
  case "${tracked_file}" in
    scripts/check_version.sh|scripts/check_docs_guardrails.sh|*.png|*.jpg|*.jpeg|*.gif|*.ico|*.woff2|*.pdf|*.zip|*.tar.gz)
      continue
      ;;
  esac
  file_hits="$(grep -nE "${LOCAL_PATH_REGEX}" "${tracked_file}" 2>/dev/null || true)"
  if [ -n "${file_hits}" ]; then
    LOCAL_PATH_HITS="${LOCAL_PATH_HITS}${tracked_file}:
${file_hits}
"
  fi
done < <(git ls-files)

if [ -n "${LOCAL_PATH_HITS}" ]; then
  fail_guard "Hardcoded local/machine-specific path(s) detected in tracked files:"
  printf '%b' "${LOCAL_PATH_HITS}" >&2
else
  echo "   - Local-path-agnostic hygiene (all tracked files): 0 violations ✅"
fi

# 4. Docs portal grounding links check (docs/index.html)
if [ -s "docs/index.html" ]; then
  for link_ref in "AGENTS.md" "FLOWS.md" "CODEGRAPH.md" "llms.txt"; do
    if ! grep -Fq "${link_ref}" docs/index.html; then
      fail_guard "docs/index.html is missing grounding reference '${link_ref}'"
    fi
  done
  echo "   - docs/index.html grounding references: verified ✅"
else
  fail_guard "docs/index.html is missing or empty"
fi

# 5. Mandatory 6-step grounding artifacts & version parity across all canonical docs
REQUIRED_DOCS=(
  "AGENTS.md"
  "README.md"
  "CONTRIBUTING.md"
  "SECURITY.md"
  "docs/ARCHITECTURE.md"
  "docs/FLOWS.md"
  "docs/CODEGRAPH.md"
  "docs/VERSIONING.md"
  "docs/index.html"
  "llms.txt"
  "docs/llms.txt"
  "skills/go-app-kit/SKILL.md"
)
for doc in "${REQUIRED_DOCS[@]}"; do
  if [ ! -s "${doc}" ]; then
    fail_guard "Required grounding/doc file missing or empty: ${doc}"
  fi
done

VERSION_SYNC_FILES=(
  "README.md"
  "AGENTS.md"
  "llms.txt"
  "docs/llms.txt"
  "docs/index.html"
  "docs/ARCHITECTURE.md"
  "docs/CODEGRAPH.md"
  "docs/FLOWS.md"
  "docs/VERSIONING.md"
)
for vf in "${VERSION_SYNC_FILES[@]}"; do
  if [ -f "${vf}" ] && ! grep -Fq "${EXPECTED_VER}" "${vf}"; then
    fail_guard "${vf} does not reference current release version ${EXPECTED_VER}"
  fi
done
echo "   - Release version v${EXPECTED_VER} parity across canonical docs & portal: verified ✅"

# 6. Core package inventory, adapter subpackages, skills, CODEOWNERS, module-agents, leaf-import & CodeGraph parity
CORE_PKGS=()
while IFS= read -r pkg; do
  [ -z "${pkg}" ] && continue
  CORE_PKGS[${#CORE_PKGS[@]}]="${pkg}"
done < <(go list ./... | sed 's|^github\.com/abeta-dev/go-app-kit/||' | grep -vE '^(github\.com/abeta-dev/go-app-kit|examples(/.*)?)$' | grep -v '/' | sort)

ADAPTER_PKGS=()
while IFS= read -r apkg; do
  [ -z "${apkg}" ] && continue
  ADAPTER_PKGS[${#ADAPTER_PKGS[@]}]="${apkg}"
done < <(go list ./... | sed 's|^github\.com/abeta-dev/go-app-kit/||' | grep -vE '^(github\.com/abeta-dev/go-app-kit|examples(/.*)?)$' | grep '/' | sort)

PKG_COUNT="${#CORE_PKGS[@]}"
COUNT_FILES=(
  "README.md"
  "AGENTS.md"
  "CONTRIBUTING.md"
  "docs/ARCHITECTURE.md"
  "docs/FLOWS.md"
  "docs/VERSIONING.md"
  "llms.txt"
  "docs/llms.txt"
  "docs/index.html"
  ".github/PULL_REQUEST_TEMPLATE.md"
)
for cf in "${COUNT_FILES[@]}"; do
  if [ -f "${cf}" ] && ! grep -Eq "\b${PKG_COUNT}\b" "${cf}"; then
    fail_guard "${cf} does not match measured core package count (${PKG_COUNT})"
  fi
done

for pkg in "${CORE_PKGS[@]}"; do
  if [ ! -s "skills/go-app-kit-${pkg}/SKILL.md" ]; then
    fail_guard "Missing companion skill: skills/go-app-kit-${pkg}/SKILL.md"
  fi
  if ! grep -Fq "/${pkg}/" .github/CODEOWNERS; then
    fail_guard "Package /${pkg}/ missing from .github/CODEOWNERS"
  fi
  if ! grep -Fq "\"${pkg}/\"" .github/module-agents.json; then
    fail_guard "Package ${pkg}/ missing from .github/module-agents.json"
  fi
  if ! grep -Fq "\"${pkg}\"" scripts/check_leaf_imports.sh; then
    fail_guard "Package ${pkg} missing from scripts/check_leaf_imports.sh"
  fi
  if ! grep -Fq "\`${pkg}\`" docs/CODEGRAPH.md; then
    fail_guard "Package ${pkg} missing from docs/CODEGRAPH.md"
  fi
done

for apkg in "${ADAPTER_PKGS[@]}"; do
  if ! grep -Fq "/${apkg}/" .github/CODEOWNERS; then
    fail_guard "Adapter subpackage /${apkg}/ missing from .github/CODEOWNERS"
  fi
  if ! grep -Fq "\"./${apkg}\"" .github/module-agents.json; then
    fail_guard "Adapter subpackage ./${apkg} missing from .github/module-agents.json"
  fi
  if ! grep -Fq "\"${apkg}\"" scripts/check_leaf_imports.sh; then
    fail_guard "Adapter subpackage ${apkg} missing from scripts/check_leaf_imports.sh"
  fi
  if ! grep -Fq "\`${apkg}\`" docs/CODEGRAPH.md; then
    fail_guard "Adapter subpackage ${apkg} missing from docs/CODEGRAPH.md"
  fi
done
echo "   - Live core package count (${PKG_COUNT}) + ${#ADAPTER_PKGS[@]} adapter subpackage(s) & skill/CODEOWNERS/module-agents/leaf/CodeGraph parity: verified ✅"


# 7. SECURITY.md active minor-series parity (prevents stale supported-version tables)
EXPECTED_MINOR="${EXPECTED_VER%.*}"
if [ -s "SECURITY.md" ]; then
  if ! grep -Eq "${EXPECTED_MINOR}\.x.*Active / Current|Active / Current.*${EXPECTED_MINOR}\.x" SECURITY.md; then
    fail_guard "SECURITY.md must mark ${EXPECTED_MINOR}.x as Active / Current"
  fi
  STALE_SEC_ACTIVE="$(grep -En 'Active / Current' SECURITY.md | grep -Ev "${EXPECTED_MINOR}\.x" || true)"
  if [ -n "${STALE_SEC_ACTIVE}" ]; then
    fail_guard "SECURITY.md marks an outdated series as Active / Current: ${STALE_SEC_ACTIVE}"
  fi
  STALE_SEC_CUR="$(grep -Eo '\(currently v[0-9]+\.[0-9]+\.[0-9]+\)' SECURITY.md | grep -Fv "(currently v${EXPECTED_VER})" || true)"
  if [ -n "${STALE_SEC_CUR}" ]; then
    fail_guard "SECURITY.md has stale current-release text: ${STALE_SEC_CUR}"
  fi
  echo "   - SECURITY.md active series (${EXPECTED_MINOR}.x) parity: verified ✅"
fi

# 8. Single-version companion consistency across canonical docs and portal
COMPANION_CONFLICTS="$(awk '
FNR == 1 { cur_repo = ""; cur_line = -100; max_dist = (FILENAME ~ /\.html$/) ? 15 : 0 }
{
  line = $0
  lower = tolower(line)
  if (lower ~ /<\/section>/) { cur_repo = ""; cur_line = -100; next }
  if (lower ~ /deprecated|since v0\.|remove in|removed in|retired in|discontinued|v0\.3\.0|v0\.2\.|v0\.4\.1|pre-migration|historical/) next
  rest = line
  while (length(rest) > 0) {
    best_pos = 0
    best_len = 0
    best_kind = ""
    best_val = ""
    p = index(rest, "go-fintech-india")
    if (p > 0 && (best_pos == 0 || p < best_pos)) { best_pos = p; best_len = 16; best_kind = "repo"; best_val = "go-fintech-india" }
    p = index(rest, "cloud-native-observability")
    if (p > 0 && (best_pos == 0 || p < best_pos)) { best_pos = p; best_len = 26; best_kind = "repo"; best_val = "cloud-native-observability" }
    p = index(rest, "go-app-kit")
    if (p > 0 && (best_pos == 0 || p < best_pos)) { best_pos = p; best_len = 10; best_kind = "repo"; best_val = "go-app-kit" }
    p = index(rest, "go-libs")
    if (p > 0 && (best_pos == 0 || p < best_pos)) { best_pos = p; best_len = 7; best_kind = "repo"; best_val = "go-libs" }
    if (match(rest, /v0\.[0-9]+\.[0-9]+/)) {
      if (best_pos == 0 || RSTART < best_pos) {
        best_pos = RSTART; best_len = RLENGTH; best_kind = "ver"; best_val = substr(rest, RSTART, RLENGTH)
      }
    }
    if (best_pos == 0) break
    if (best_kind == "repo") {
      cur_repo = best_val
      cur_line = FNR
    } else if (best_kind == "ver" && cur_repo != "" && (FNR - cur_line) <= max_dist) {
      k = cur_repo ":" best_val
      if (!(k in seen)) {
        seen[k] = FILENAME ":" FNR
        if (cur_repo in versions) {
          versions[cur_repo] = versions[cur_repo] ", " best_val " (" FILENAME ":" FNR ")"
          counts[cur_repo]++
        } else {
          versions[cur_repo] = best_val " (" FILENAME ":" FNR ")"
          counts[cur_repo] = 1
        }
      }
    }
    rest = substr(rest, best_pos + best_len)
  }
}
END {
  for (r in counts) {
    if (counts[r] > 1) {
      printf "%s has conflicting versions: %s\n", r, versions[r]
    }
  }
}
' docs/index.html README.md AGENTS.md llms.txt docs/llms.txt)"
if [ -n "${COMPANION_CONFLICTS}" ]; then
  fail_guard "Split-brain companion version drift detected:
${COMPANION_CONFLICTS}"
else
  echo "   - Single-version companion consistency (portal + canonical docs): verified ✅"
fi

# 9. Active // Deprecated: Since vX.Y.Z documentation synchronization
LIVE_DEP_VERS="$(git grep -hE '^[[:space:]]*//[[:space:]]*Deprecated: Since v[0-9]+\.[0-9]+\.[0-9]+' -- '*.go' ':!*_test.go' 2>/dev/null | sed -n -E 's/.*Since (v[0-9]+\.[0-9]+\.[0-9]+).*/\1/p' | sort -u || true)"
if [ -n "${LIVE_DEP_VERS}" ]; then
  DOC_DEP_HITS="$(grep -rnEi 'deprecated[[:space:]]+since[[:space:]]+`?v[0-9]+\.[0-9]+\.[0-9]+`?' README.md AGENTS.md docs/ARCHITECTURE.md docs/VERSIONING.md llms.txt docs/llms.txt docs/index.html skills/ 2>/dev/null || true)"
  if [ -n "${DOC_DEP_HITS}" ]; then
    while IFS= read -r dline; do
      [ -z "${dline}" ] && continue
      cited_ver="$(printf '%s\n' "${dline}" | sed -n -E 's/.*[Dd]eprecated[[:space:]]+[Ss]ince[[:space:]]+`?(v[0-9]+\.[0-9]+\.[0-9]+)`?.*/\1/p')"
      [ -z "${cited_ver}" ] && continue
      if ! printf '%s\n' "${LIVE_DEP_VERS}" | grep -Fxq "${cited_ver}"; then
        fail_guard "Documentation cites 'deprecated since ${cited_ver}' which does not match live Go source annotations (${LIVE_DEP_VERS}): ${dline}"
      fi
    done <<< "${DOC_DEP_HITS}"
  fi
  echo "   - Active deprecation 'Since vX.Y.Z' doc synchronization: verified ✅"
fi

# 10. Reject removed v0.18.0 symbols in active docs/portal/skills snippets (outside removal notices)
REMOVED_V18_REGEX='outbox\.NewPGStore|audit\.NewPGRecorder|outbox\.DBOperator|audit\.DBOperator|outbox\.Store([^A-Za-z0-9_]|$)|audit\.WithActor|audit\.WithIP|RelayConfig\.Store'
REMOVED_V18_HITS=""
while IFS= read -r doc_file; do
  [ -f "${doc_file}" ] || continue
  case "${doc_file}" in
    CHANGELOG.md|docs/VERSIONING.md|llms.txt|docs/llms.txt|scripts/*)
      continue
      ;;
    *.md|docs/index.html)
      ;;
    *)
      continue
      ;;
  esac
  # Filter out explicit historical removal notices ("removed in v0.18.0", "retired in v0.18.0")
  f_hits="$(grep -nE "${REMOVED_V18_REGEX}" "${doc_file}" 2>/dev/null | grep -Evi 'removed in `?v0\.18\.0`?|retired in `?v0\.18\.0`?' || true)"
  if [ -n "${f_hits}" ]; then
    REMOVED_V18_HITS="${REMOVED_V18_HITS}${doc_file}:
${f_hits}
"
  fi
done < <(git ls-files)

if [ -n "${REMOVED_V18_HITS}" ]; then
  fail_guard "Removed v0.18.0 symbols found in active documentation/portal/skill snippets:"
  printf '%b' "${REMOVED_V18_HITS}" >&2
else
  echo "   - Removed v0.18.0 symbol hygiene across docs/portal/skills: 0 violations ✅"
fi

echo "========================================================"
if [ "${FAILED}" -ne 0 ]; then
  echo "❌ PR documentation, llms.txt, CodeGraph & path guardrails failed!" >&2
  exit 1
fi
echo "✅ All PR documentation, llms.txt, CodeGraph & path-agnostic guardrails passed!"
echo "========================================================"
