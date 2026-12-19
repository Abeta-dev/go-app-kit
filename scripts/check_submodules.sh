#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Optional Adapter Submodule Gate
#
# go-app-kit keeps heavy third-party drivers out of the root module by shipping
# them as separate Go modules (own go.mod) nested in the repository tree:
#
#   mongo      -> github.com/abeta-dev/go-app-kit/mongo      (mongo-driver/v2)
#   storage/s3 -> github.com/abeta-dev/go-app-kit/storage/s3 (minio-go/v7)
#
# For every registered submodule this gate enforces:
#   1. Root isolation: the root go.mod / go.sum never mention the submodule's
#      heavy dependency, and the root module never requires the submodule.
#   2. The submodule has its own go.mod, no replace directives, a clean
#      `go mod verify`, gofmt, and `go vet`.
#   3. `go test -race` passes. With REQUIRE_INTEGRATION=1 the suite runs with
#      `-tags=integration` against the live backend (MONGO_TEST_URL) and the
#      statement coverage must be exactly 100.0%. Without it the unit suite
#      runs (backend-bound tests skip cleanly) and coverage is only reported.
#
# Bash 3.2 compatible (verified by ./scripts/test_bash_compat.sh).
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

# "<dir>|<heavy dependency pattern>"
SUBMODULES=(
  "mongo|go\\.mongodb\\.org/mongo-driver"
  "storage/s3|github\\.com/minio/minio-go"
)

FAILED_COUNT=0
fail() {
  echo "❌ Error: $*" >&2
  FAILED_COUNT=$((FAILED_COUNT + 1))
}

echo "========================================================"
echo "🧩 Verifying Optional Adapter Submodules (${#SUBMODULES[@]} registered)"
echo "========================================================"

for entry in "${SUBMODULES[@]}"; do
  dir="${entry%%|*}"
  heavy="${entry#*|}"
  echo "🔍 Submodule '${dir}'"

  if [ ! -f "${dir}/go.mod" ]; then
    fail "${dir}/go.mod is missing"
    continue
  fi

  # 1. Root isolation
  if grep -Eq "${heavy}" go.mod go.sum; then
    fail "root go.mod/go.sum leaked the heavy dependency of '${dir}' (${heavy})"
    continue
  fi
  if grep -Eq "github\\.com/abeta-dev/go-app-kit/${dir}([[:space:]]|$)" go.mod; then
    fail "root go.mod must not require submodule '${dir}'"
    continue
  fi
  echo "   - root module isolation: clean ✅"

  if grep -Eq '^[[:space:]]*replace[[:space:]]+' "${dir}/go.mod"; then
    fail "${dir}/go.mod contains a replace directive"
    continue
  fi

  (
    cd "${dir}"
    go mod verify >/dev/null
    UNFORMATTED="$(gofmt -l .)"
    if [ -n "${UNFORMATTED}" ]; then
      echo "❌ unformatted files in ${dir}: ${UNFORMATTED}" >&2
      exit 1
    fi
    go vet ./...
    go vet -tags=integration ./...

    COVER_FILE="$(mktemp)"
    trap 'rm -f "${COVER_FILE}"' EXIT
    if [ "${REQUIRE_INTEGRATION:-0}" = "1" ]; then
      go test -race -count=1 -tags=integration -coverprofile="${COVER_FILE}" ./...
    else
      go test -race -count=1 -coverprofile="${COVER_FILE}" ./...
    fi
    TOTAL="$(go tool cover -func="${COVER_FILE}" | awk '/^total:/ { print $3 }')"
    echo "   - statement coverage: ${TOTAL}"
    if [ "${REQUIRE_INTEGRATION:-0}" = "1" ] && [ "${TOTAL}" != "100.0%" ]; then
      echo "❌ ${dir} coverage ${TOTAL} is not 100.0% with integration tests" >&2
      exit 1
    fi
  ) || { fail "submodule '${dir}' verification failed"; continue; }
  echo "   - fmt/vet/race/coverage: ✅"
done

echo "========================================================"
if [ "${FAILED_COUNT}" -ne 0 ]; then
  echo "❌ Error: ${FAILED_COUNT} submodule check(s) failed!" >&2
  exit 1
fi
echo "✅ All optional adapter submodules satisfy isolation and quality gates!"
echo "========================================================"
