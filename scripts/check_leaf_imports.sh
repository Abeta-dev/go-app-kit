#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Leaf Package Import Isolation & Minimal Footprint Gate
#
# Guarantees that:
#   1. Gate 1 — Zero Cross-Package Sibling Coupling:
#      None of the 15 core packages (audit, avscan, consent, dataport, expirywatch,
#      export, lgtmclient, linkpreview, notifications, outbox, pdf, privacy, scheduler, storage, upload) import
#      any sibling github.com/abeta-dev/go-app-kit/* package across production,
#      internal test, or external test files (only examples/invoice_service composes
#      multiple go-app-kit packages).
#      Driver adapter subpackages (audit/pgstore, notifications/pgstore, outbox/pgstore) may import only
#      their own parent package and never any sibling core package.
#   2. Gate 2 — Heavy Dependency & Domain Isolation per Package:
#      Verified via both `go list -deps` and isolated temporary `go.mod`
#      consumer sandboxes:
#        - audit, avscan, consent, dataport, expirywatch, export, lgtmclient, linkpreview,
#          outbox, pdf, privacy, notifications, storage, scheduler, upload never pull
#          github.com/jackc/pgx, github.com/gin-gonic/gin, or
#          github.com/abeta-dev/go-fintech-india into a consumer's dependency
#          graph or go.sum.
#        - audit/pgstore, notifications/pgstore, outbox/pgstore never pull github.com/gin-gonic/gin or
#          github.com/abeta-dev/go-fintech-india into a consumer's dependency
#          graph or go.sum.
#
# Bash 3.2 compatible (verified by ./scripts/test_bash_compat.sh).
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

readonly MODULE="github.com/abeta-dev/go-app-kit"
CORE_PACKAGES=("audit" "avscan" "consent" "dataport" "expirywatch" "export" "lgtmclient" "linkpreview" "notifications" "outbox" "pdf" "privacy" "scheduler" "storage" "upload")
ADAPTER_PACKAGES=("audit/pgstore" "notifications/pgstore" "outbox/pgstore" "storage/storagetest")
ALL_CHECKED_PACKAGES=("${CORE_PACKAGES[@]}" "${ADAPTER_PACKAGES[@]}")

echo "========================================================"
echo "🍃 Verifying Leaf-Package Import & Dependency Isolation"
echo "   Checking ${#CORE_PACKAGES[@]} core packages + ${#ADAPTER_PACKAGES[@]} adapter subpackages"
echo "========================================================"

FAILED_COUNT=0

# ------------------------------------------------------------------------------
# Gate 1: Zero Cross-Package Sibling Coupling Across All Core & Adapter Packages
# ------------------------------------------------------------------------------
echo "🔍 Gate 1: Verifying zero cross-package sibling coupling..."
for pkg in "${ALL_CHECKED_PACKAGES[@]}"; do
  PARENT_PKG="${pkg%%/*}"
  ALL_IMPORTS="$(go list -f '{{join .Imports "\n"}}{{"\n"}}{{join .TestImports "\n"}}{{"\n"}}{{join .XTestImports "\n"}}' "./${pkg}")"
  SIBLING_IMPORTS="$(printf '%s\n' "${ALL_IMPORTS}" \
    | grep -E "^${MODULE}/" \
    | grep -vE "^${MODULE}/${PARENT_PKG}(/|$)" \
    | sort -u || true)"

  if [ -n "${SIBLING_IMPORTS}" ]; then
    echo "❌ Error: '${pkg}' imports sibling go-app-kit package(s): ${SIBLING_IMPORTS}" >&2
    FAILED_COUNT=$((FAILED_COUNT + 1))
  else
    echo "   - ${pkg}: zero sibling go-app-kit imports ✅"
  fi
done

# ------------------------------------------------------------------------------
# Gate 2: Heavy Dependency & Domain Isolation per Package
# ------------------------------------------------------------------------------
echo "🔍 Gate 2: Verifying transitive dependency & isolated go.mod sandbox resolution..."

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

for pkg in "${ALL_CHECKED_PACKAGES[@]}"; do
  case "${pkg}" in
    audit|avscan|consent|dataport|expirywatch|export|lgtmclient|linkpreview|outbox|pdf|privacy|notifications|storage|storage/storagetest|scheduler|upload)
      FORBIDDEN_PATTERN='github\.com/jackc/pgx|github\.com/gin-gonic/gin|github\.com/abeta-dev/go-fintech-india'
      FORBIDDEN_DESC='pgx, gin, go-fintech-india'
      ;;
    audit/pgstore|notifications/pgstore|outbox/pgstore)
      FORBIDDEN_PATTERN='github\.com/gin-gonic/gin|github\.com/abeta-dev/go-fintech-india'
      FORBIDDEN_DESC='gin, go-fintech-india'
      ;;
    *)
      echo "❌ Error: unknown package '${pkg}'" >&2
      exit 1
      ;;
  esac

  # 2a. Direct repository dependency graph check
  DIRECT_LEAK="$(go list -deps "./${pkg}" | grep -E "${FORBIDDEN_PATTERN}" | sort -u | tr '\n' ' ' || true)"
  if [ -n "${DIRECT_LEAK}" ]; then
    echo "❌ Error: '${pkg}' dependency graph leaked forbidden packages (${FORBIDDEN_DESC}): ${DIRECT_LEAK}" >&2
    FAILED_COUNT=$((FAILED_COUNT + 1))
    continue
  fi

  # 2b. Isolated temporary go.mod consumer sandbox check
  PKG_SLUG="$(printf '%s' "${pkg}" | tr '/' '_')"
  PKG_DIR="${TMP_DIR}/${PKG_SLUG}"
  mkdir -p "${PKG_DIR}"
  (
    cd "${PKG_DIR}"
    GOWORK=off go mod init "verify_leaf_${PKG_SLUG}" >/dev/null 2>&1
    cat << EOF > main.go
package main

import (
	_ "${MODULE}/${pkg}"
)

func main() {}
EOF
    GOWORK=off go mod edit -replace "${MODULE}=${ROOT_DIR}" >/dev/null 2>&1
    if ! TIDY_ERR="$(GOWORK=off go mod tidy 2>&1)"; then
      echo "❌ Error: 'go mod tidy' failed for '${pkg}': ${TIDY_ERR}" >&2
      exit 1
    fi

    SANDBOX_DEPS_LEAK="$(GOWORK=off go list -deps . | grep -E "${FORBIDDEN_PATTERN}" | sort -u | tr '\n' ' ' || true)"
    if [ -n "${SANDBOX_DEPS_LEAK}" ]; then
      echo "❌ Error: isolated consumer of '${pkg}' pulled forbidden packages (${FORBIDDEN_DESC}) into dependency graph: ${SANDBOX_DEPS_LEAK}" >&2
      exit 1
    fi

    if [ -f go.sum ] && grep -E "${FORBIDDEN_PATTERN}" go.sum >/dev/null 2>&1; then
      SUM_LEAK="$(grep -E "${FORBIDDEN_PATTERN}" go.sum | awk '{print $1}' | sort -u | tr '\n' ' ')"
      echo "❌ Error: isolated consumer of '${pkg}' leaked forbidden modules (${FORBIDDEN_DESC}) into go.sum: ${SUM_LEAK}" >&2
      exit 1
    fi

    echo "   - ${pkg}: clean isolated consumer import ✅ (0 forbidden deps: ${FORBIDDEN_DESC})"
  ) || FAILED_COUNT=$((FAILED_COUNT + 1))
done

echo "========================================================"
if [ "${FAILED_COUNT}" -ne 0 ]; then
  echo "❌ Error: ${FAILED_COUNT} leaf-import isolation check(s) failed!" >&2
  exit 1
fi

echo "✅ All ${#CORE_PACKAGES[@]} core packages and ${#ADAPTER_PACKAGES[@]} adapter subpackages satisfy zero sibling coupling and minimal-footprint dependency isolation!"
echo "========================================================"
