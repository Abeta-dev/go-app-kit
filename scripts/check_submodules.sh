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

# "<dir>|<heavy dependency pattern>|<offline coverage floor>"
# Default offline unit floor applies to backend-coupled submodules (e.g. mongo);
# offline-mocked submodules (storage/s3) enforce 100.0% offline statement coverage.
OFFLINE_COVERAGE_FLOOR="${SUBMODULE_OFFLINE_COVERAGE_FLOOR:-90.0}"
SUBMODULES=(
  "mongo|go\\.mongodb\\.org/mongo-driver|${OFFLINE_COVERAGE_FLOOR}"
  "storage/s3|github\\.com/minio/minio-go|100.0"
)

# Auto-discover any additional nested Go modules (excluding examples/) so new submodules
# cannot silently bypass isolation, lint, vet, race, and coverage gates.
while IFS= read -r gomod; do
  [ -z "${gomod}" ] && continue
  discovered="${gomod#./}"
  discovered="${discovered%/go.mod}"
  registered=0
  for entry in "${SUBMODULES[@]}"; do
    if [ "${entry%%|*}" = "${discovered}" ]; then
      registered=1
      break
    fi
  done
  if [ "${registered}" -eq 0 ]; then
    SUBMODULES[${#SUBMODULES[@]}]="${discovered}||${OFFLINE_COVERAGE_FLOOR}"
  fi
done < <(find . -mindepth 2 -name go.mod -not -path './.git/*' -not -path './examples/*' -not -path './vendor/*' | sort)

GOLANGCI_BIN="$(command -v golangci-lint || true)"
if [ -z "${GOLANGCI_BIN}" ]; then
  GOPATH_BIN="$(go env GOPATH 2>/dev/null || true)/bin/golangci-lint"
  if [ -x "${GOPATH_BIN}" ]; then
    GOLANGCI_BIN="${GOPATH_BIN}"
  fi
fi

FAILED_COUNT=0
fail() {
  echo "❌ Error: $*" >&2
  FAILED_COUNT=$((FAILED_COUNT + 1))
}

echo "========================================================"
echo "🧩 Verifying Optional Adapter Submodules (${#SUBMODULES[@]} discovered)"
echo "========================================================"

for entry in "${SUBMODULES[@]}"; do
  IFS='|' read -r dir heavy submod_floor <<< "${entry}"
  submod_floor="${submod_floor:-${OFFLINE_COVERAGE_FLOOR}}"
  echo "🔍 Submodule '${dir}'"

  if [ ! -f "${dir}/go.mod" ]; then
    fail "${dir}/go.mod is missing"
    continue
  fi

  # 1. Root isolation
  if [ -n "${heavy}" ] && grep -Eq "${heavy}" go.mod go.sum; then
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

    if [ -n "${GOLANGCI_BIN}" ]; then
      "${GOLANGCI_BIN}" run --config="${ROOT_DIR}/.golangci.yml" --build-tags=integration ./...
      echo "   - golangci-lint: clean ✅"
    fi

    COVER_FILE="$(mktemp)"
    trap 'rm -f "${COVER_FILE}"' EXIT
    if [ "${REQUIRE_INTEGRATION:-0}" = "1" ]; then
      go test -race -count=1 -tags=integration -coverprofile="${COVER_FILE}" ./...
    else
      go test -race -count=1 -coverprofile="${COVER_FILE}" ./...
    fi
    TOTAL="$(go tool cover -func="${COVER_FILE}" | awk '/^total:/ { print $3 }')"
    echo "   - statement coverage: ${TOTAL}"
    if [ "${REQUIRE_INTEGRATION:-0}" = "1" ]; then
      if [ "${TOTAL}" != "100.0%" ]; then
        echo "❌ ${dir} coverage ${TOTAL} is not 100.0% with integration tests" >&2
        exit 1
      fi
    else
      COV_NUM="${TOTAL%\%}"
      if ! awk -v cov="${COV_NUM}" -v floor="${submod_floor}" 'BEGIN { exit !(cov + 0 >= floor + 0) }'; then
        echo "❌ ${dir} offline unit coverage ${TOTAL} is below required floor ${submod_floor}%" >&2
        exit 1
      fi
    fi
  ) || { fail "submodule '${dir}' verification failed"; continue; }
  echo "   - fmt/vet/lint/race/coverage: ✅"
done

echo "========================================================"
if [ "${FAILED_COUNT}" -ne 0 ]; then
  echo "❌ Error: ${FAILED_COUNT} submodule check(s) failed!" >&2
  exit 1
fi
echo "✅ All optional adapter submodules satisfy isolation and quality gates!"
echo "========================================================"
