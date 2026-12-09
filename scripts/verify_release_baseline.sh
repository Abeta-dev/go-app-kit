#!/usr/bin/env bash
set -euo pipefail

# Verify immutable published baseline evidence. This intentionally performs live
# network checks against the git remote, Go module proxy, and Go checksum
# database (sum.golang.org), and is designed for scheduled/manual baseline
# workflows and release investigations rather than the pull-request fast path.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

readonly SEMVER_PATTERN='[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?'
readonly HISTORICAL_V021_TAG_OBJECT='277ad0741cd723d8c2c445b24dec5608cf1a1c3b'
readonly HISTORICAL_V021_COMMIT='bbb29710fd5622023b9b30bd3c9151d4d5517832'
readonly HISTORICAL_V030_COMMIT='a4501b6ee165c475811e6e3c43dab9b20907d25e'

GIT_REMOTE="${GIT_REMOTE:-origin}"
PROXY_URL="${GOPROXY_URL:-https://proxy.golang.org}"
SUMDB_URL="${GOSUMDB:-sum.golang.org}"
RETRY_ATTEMPTS="${RELEASE_PROXY_RETRY_ATTEMPTS:-4}"
RETRY_INITIAL_DELAY_SECONDS="${RELEASE_PROXY_RETRY_INITIAL_DELAY_SECONDS:-2}"

for command in go curl git awk sed; do
  command -v "${command}" >/dev/null || {
    echo "ERROR: ${command} must be on PATH" >&2
    exit 1
  }
done

git remote get-url "${GIT_REMOTE}" >/dev/null

MODULE="$(GOWORK=off go list -m -f '{{.Path}}')"
PUBLISHED_VERSION="${RELEASE_BASELINE_VERSION:-}"
if [[ -z "${PUBLISHED_VERSION}" ]]; then
  changelog_ver="$(grep -E "^## \[${SEMVER_PATTERN}\]" CHANGELOG.md | head -n1 | sed -E "s/^## \[(${SEMVER_PATTERN})\].*/\1/")"
  [[ -n "${changelog_ver}" ]] || {
    echo 'ERROR: could not determine latest released version from CHANGELOG.md' >&2
    exit 1
  }
  PUBLISHED_VERSION="v${changelog_ver}"
fi

GOLIBS_VERSION="$(awk '$1 == "github.com/abeta-dev/go-libs" { print $2; exit }' go.mod)"
FINTECH_VERSION="$(awk '$1 == "github.com/abeta-dev/go-fintech-india" { print $2; exit }' go.mod)"
[[ -n "${GOLIBS_VERSION}" ]] || {
  echo 'ERROR: could not determine github.com/abeta-dev/go-libs version from go.mod' >&2
  exit 1
}
[[ -n "${FINTECH_VERSION}" ]] || {
  echo 'ERROR: could not determine github.com/abeta-dev/go-fintech-india version from go.mod' >&2
  exit 1
}

tmp_dir="$(mktemp -d)"
cleanup() {
  local exit_code=$?
  chmod -R u+w "${tmp_dir}" 2>/dev/null || true
  rm -rf "${tmp_dir}" 2>/dev/null || true
  trap - EXIT
  exit "${exit_code}"
}
trap cleanup EXIT

assert_equals() {
  local label="$1" want="$2" got="$3"
  [[ "${got}" == "${want}" ]] || {
    printf 'ERROR: %s mismatch\n  expected: %s\n  got:      %s\n' "${label}" "${want}" "${got}" >&2
    exit 1
  }
  printf 'OK: %s: %s\n' "${label}" "${got}"
}

assert_nonempty() {
  local label="$1" val="$2"
  [[ -n "${val}" ]] || {
    printf 'ERROR: %s is empty\n' "${label}" >&2
    exit 1
  }
  printf 'OK: %s: %s\n' "${label}" "${val}"
}

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null; then
    sha256sum "${file}" | awk '{print $1}'
  elif command -v shasum >/dev/null; then
    shasum -a 256 "${file}" | awk '{print $1}'
  elif command -v openssl >/dev/null; then
    openssl dgst -sha256 "${file}" | awk '{print $NF}'
  else
    echo 'ERROR: sha256sum, shasum, or openssl is required' >&2
    return 1
  fi
}

module_field() {
  sed -n "s/^[[:space:]]*\"$2\": \"\\([^\"]*\\)\".*/\\1/p" <<<"$1" | head -n1
}

fetch_with_retry() {
  local url="$1"
  local output="$2"
  local attempt=1
  local delay="${RETRY_INITIAL_DELAY_SECONDS}"
  local err_file="${tmp_dir}/curl-error"

  while (( attempt <= RETRY_ATTEMPTS )); do
    rm -f "${output}" "${err_file}"
    if curl --fail --silent --show-error --location --retry 0 "${url}" -o "${output}" 2>"${err_file}"; then
      return 0
    fi
    if (( attempt == RETRY_ATTEMPTS )); then
      echo "ERROR: failed to fetch ${url} after ${RETRY_ATTEMPTS} attempts: $(tr '\n' ' ' < "${err_file}")" >&2
      return 1
    fi
    echo "Retrying ${url} in ${delay}s (attempt ${attempt}/${RETRY_ATTEMPTS})..." >&2
    sleep "${delay}"
    delay=$((delay * 2))
    attempt=$((attempt + 1))
  done
}

verify_proxy_module() {
  local module="$1" version="$2" expected_commit="$3" label="$4"
  local base_url="${PROXY_URL%/}/${module}/@v/${version}"
  local info info_version info_hash
  local proxy_zip="${tmp_dir}/${label}-proxy.zip"
  local proxy_mod="${tmp_dir}/${label}-proxy.mod"
  local proxy_info="${tmp_dir}/${label}-proxy.info"
  local mod_cache="${tmp_dir}/gomodcache-${label}"
  local json dl_version dl_sum dl_gomod_sum dl_zip dl_mod
  local proxy_zip_sha proxy_mod_sha

  fetch_with_retry "${base_url}.info" "${proxy_info}"
  info="$(cat "${proxy_info}")"
  info_version="$(sed -n 's/.*"Version":"\([^"]*\)".*/\1/p' <<<"${info}")"
  assert_equals "${label} proxy version" "${version}" "${info_version}"

  if [[ -n "${expected_commit}" ]]; then
    info_hash="$(sed -n 's/.*"Hash":"\([^"]*\)".*/\1/p' <<<"${info}")"
    if [[ -n "${info_hash}" ]]; then
      assert_equals "${label} proxy commit" "${expected_commit}" "${info_hash}"
    fi
  fi

  fetch_with_retry "${base_url}.zip" "${proxy_zip}"
  fetch_with_retry "${base_url}.mod" "${proxy_mod}"
  proxy_zip_sha="$(sha256_file "${proxy_zip}")"
  proxy_mod_sha="$(sha256_file "${proxy_mod}")"
  assert_nonempty "${label} proxy zip SHA-256" "${proxy_zip_sha}"
  assert_nonempty "${label} proxy module SHA-256" "${proxy_mod_sha}"

  local attempt=1
  local delay="${RETRY_INITIAL_DELAY_SECONDS}"
  local dl_err="${tmp_dir}/go-download-${label}.err"
  json=''
  while (( attempt <= RETRY_ATTEMPTS )); do
    chmod -R u+w "${mod_cache}" 2>/dev/null || true
    rm -rf "${mod_cache}" "${dl_err}"
    mkdir -p "${mod_cache}"
    if json="$(GOWORK=off GOMODCACHE="${mod_cache}" GOPROXY="${PROXY_URL}" GOSUMDB="${SUMDB_URL}" go mod download -json "${module}@${version}" 2>"${dl_err}")"; then
      break
    fi
    if (( attempt == RETRY_ATTEMPTS )); then
      echo "ERROR: go mod download failed for ${module}@${version} after ${RETRY_ATTEMPTS} attempts:" >&2
      cat "${dl_err}" >&2
      return 1
    fi
    echo "Retrying go mod download ${module}@${version} in ${delay}s (attempt ${attempt}/${RETRY_ATTEMPTS})..." >&2
    sleep "${delay}"
    delay=$((delay * 2))
    attempt=$((attempt + 1))
  done

  dl_version="$(module_field "${json}" Version)"
  dl_sum="$(module_field "${json}" Sum)"
  dl_gomod_sum="$(module_field "${json}" GoModSum)"
  dl_zip="$(module_field "${json}" Zip)"
  dl_mod="$(module_field "${json}" GoMod)"

  assert_equals "${label} resolved version" "${version}" "${dl_version}"
  [[ "${dl_sum}" == h1:* ]] || {
    echo "ERROR: ${label} unexpected Go module checksum: ${dl_sum}" >&2
    exit 1
  }
  [[ "${dl_gomod_sum}" == h1:* ]] || {
    echo "ERROR: ${label} unexpected Go module file checksum: ${dl_gomod_sum}" >&2
    exit 1
  }
  printf 'OK: %s Go module checksum: %s\n' "${label}" "${dl_sum}"
  printf 'OK: %s Go module file checksum: %s\n' "${label}" "${dl_gomod_sum}"

  assert_equals "${label} downloaded zip matches proxy" "${proxy_zip_sha}" "$(sha256_file "${dl_zip}")"
  assert_equals "${label} downloaded mod matches proxy" "${proxy_mod_sha}" "$(sha256_file "${dl_mod}")"

  chmod -R u+w "${mod_cache}" 2>/dev/null || true
  rm -rf "${mod_cache}"
}

echo '========================================================'
echo "Verifying immutable release baseline for ${MODULE}"
printf '  - Target release:      %s\n' "${PUBLISHED_VERSION}"
printf '  - go-libs pin:         %s\n' "${GOLIBS_VERSION}"
printf '  - go-fintech-india pin:%s\n' " ${FINTECH_VERSION}"
printf '  - Proxy / SumDB:       %s / %s\n' "${PROXY_URL}" "${SUMDB_URL}"
echo '========================================================'

# 1. Historical pre-migration git tag immutability checks on origin (tag objects
#    must never be moved, deleted, or rewritten).
hist_v021_tag_object="$(git ls-remote --tags --refs "${GIT_REMOTE}" 'refs/tags/v0.2.1' | awk 'NR == 1 { print $1 }')"
hist_v021_commit="$(git ls-remote "${GIT_REMOTE}" 'refs/tags/v0.2.1^{}' | awk 'NR == 1 { print $1 }')"
assert_equals 'historical v0.2.1 remote tag object' "${HISTORICAL_V021_TAG_OBJECT}" "${hist_v021_tag_object}"
assert_equals 'historical v0.2.1 remote tagged commit' "${HISTORICAL_V021_COMMIT}" "${hist_v021_commit}"

hist_v030_tag_object="$(git ls-remote --tags --refs "${GIT_REMOTE}" 'refs/tags/v0.3.0' | awk 'NR == 1 { print $1 }')"
assert_equals 'historical v0.3.0 lightweight tag object' "${HISTORICAL_V030_COMMIT}" "${hist_v030_tag_object}"
if git ls-remote "${GIT_REMOTE}" 'refs/tags/v0.3.0^{}' | grep -q .; then
  echo 'ERROR: historical v0.3.0 must remain a lightweight tag' >&2
  exit 1
fi
echo 'OK: historical v0.3.0 remains a lightweight tag'

# 2. Current published abeta-dev release annotated tag check on origin.
published_tag_object="$(git ls-remote --tags --refs "${GIT_REMOTE}" "refs/tags/${PUBLISHED_VERSION}" | awk 'NR == 1 { print $1 }')"
published_commit="$(git ls-remote "${GIT_REMOTE}" "refs/tags/${PUBLISHED_VERSION}^{}" | awk 'NR == 1 { print $1 }')"
assert_nonempty "${PUBLISHED_VERSION} remote annotated tag object" "${published_tag_object}"
assert_nonempty "${PUBLISHED_VERSION} remote tagged commit" "${published_commit}"
if [[ "${published_tag_object}" == "${published_commit}" ]]; then
  echo "ERROR: ${PUBLISHED_VERSION} must be an annotated tag, not lightweight" >&2
  exit 1
fi

# 3. Verify current published abeta-dev release & go.mod-pinned companion deps
#    against proxy.golang.org + sum.golang.org.
verify_proxy_module "${MODULE}" "${PUBLISHED_VERSION}" "${published_commit}" "app-kit-${PUBLISHED_VERSION}"

if git cat-file -e "${published_commit}^{commit}" 2>/dev/null; then
  git show "${published_commit}:go.mod" > "${tmp_dir}/git-${PUBLISHED_VERSION}.mod"
  assert_equals \
    "app-kit-${PUBLISHED_VERSION} proxy go.mod matches git tag" \
    "$(sha256_file "${tmp_dir}/git-${PUBLISHED_VERSION}.mod")" \
    "$(sha256_file "${tmp_dir}/app-kit-${PUBLISHED_VERSION}-proxy.mod")"
fi

verify_proxy_module 'github.com/abeta-dev/go-libs' "${GOLIBS_VERSION}" '' "go-libs-${GOLIBS_VERSION}"
verify_proxy_module 'github.com/abeta-dev/go-fintech-india' "${FINTECH_VERSION}" '' "go-fintech-india-${FINTECH_VERSION}"

# 4. Isolated consumer build against the published abeta-dev release.
scratch_dir="${tmp_dir}/isolated-consumer"
consumer_modcache="${tmp_dir}/isolated-modcache"
mkdir -p "${scratch_dir}" "${consumer_modcache}"
(
  cd "${scratch_dir}"
  GOWORK=off go mod init example.com/go-app-kit-baseline-consumer >/dev/null
  GOWORK=off GOMODCACHE="${consumer_modcache}" GOPROXY="${PROXY_URL}" GOSUMDB="${SUMDB_URL}" \
    go get "${MODULE}/export@${PUBLISHED_VERSION}"
  cat > main.go <<'EOF'
package main

import (
	"bytes"
	"fmt"

	kitexport "github.com/abeta-dev/go-app-kit/export"
)

func main() {
	var output bytes.Buffer
	writer := kitexport.NewCSVStreamer[struct{}](&output, nil)
	fmt.Println(writer.Close())
}
EOF
  GOWORK=off GOMODCACHE="${consumer_modcache}" GOPROXY="${PROXY_URL}" GOSUMDB="${SUMDB_URL}" go build .
  if grep -q "${ROOT_DIR}" go.mod go.sum; then
    echo 'ERROR: isolated consumer unexpectedly references source checkout' >&2
    exit 1
  fi
)

echo "Release baseline verification passed for ${MODULE}@${PUBLISHED_VERSION} and published dependencies."
