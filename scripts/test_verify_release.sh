#!/usr/bin/env bash
set -euo pipefail

# Exercise retry (module root and isolated consumer), final diagnostics, failed
# manifests, portable SHA selection, and prerelease parsing without a proxy.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

TMP_DIR="$(mktemp -d)"
TEST_REPO="${TMP_DIR}/repo"
cleanup() {
  git worktree remove --force "${TEST_REPO}" >/dev/null 2>&1 || true
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

git worktree add --detach "${TEST_REPO}" v0.2.1 >/dev/null
cp scripts/verify_release.sh scripts/check_version.sh scripts/check_coverage.sh scripts/verify_changelog_symbols.sh "${TEST_REPO}/scripts/"
chmod +x "${TEST_REPO}/scripts/"*.sh

FAKE_GO="${TMP_DIR}/go"
STATE_FILE="${TMP_DIR}/attempts"
SLEEP_LOG="${TMP_DIR}/sleep.log"
MANIFEST_PATH="${TMP_DIR}/release-manifest.json"

cat > "${FAKE_GO}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == 'list' ]]; then
  printf '%s\n' 'github.com/abeta-dev/go-app-kit'
  exit 0
fi
if [[ "$1" == 'mod' && "$2" == 'init' ]]; then
  exit 0
fi
if [[ "$1" == 'mod' && "$2" == 'download' ]] || [[ "$1" == 'get' ]]; then
  attempt=$(cat "$FAKE_GO_STATE" 2>/dev/null || printf '0')
  attempt=$((attempt + 1))
  printf '%s\n' "$attempt" > "$FAKE_GO_STATE"
  if (( attempt == 1 || attempt == 3 )); then
    echo "synthetic proxy failure ${attempt}" >&2
    exit 1
  fi
  if [[ "$1" == 'get' ]]; then
    exit 0
  fi
  cat <<JSON
{
  "Path": "github.com/abeta-dev/go-app-kit",
  "Version": "v0.2.1",
  "Sum": "h1:synthetic-module-sum",
  "GoModSum": "h1:synthetic-go-mod-sum"
}
JSON
  exit 0
fi
if [[ "$1" == 'build' ]]; then
  exit 0
fi
echo "unexpected fake go invocation: $*" >&2
exit 2
EOF
chmod +x "${FAKE_GO}"

cat > "${TMP_DIR}/sleep" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$1" >> "$FAKE_SLEEP_LOG"
EOF
chmod +x "${TMP_DIR}/sleep"

# Stub only the expensive/checkout truth gates; retry behavior is the unit under
# test and all Git tag identity checks still run against the worktree.
cat > "${TEST_REPO}/scripts/check_version.sh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${TEST_REPO}/scripts/check_version.sh"

output=$(cd "${TEST_REPO}" && \
  GO_CMD="${FAKE_GO}" FAKE_GO_STATE="${STATE_FILE}" FAKE_SLEEP_LOG="${SLEEP_LOG}" \
  RELEASE_PROXY_SLEEP_COMMAND="${TMP_DIR}/sleep" RELEASE_PROXY_RETRY_ATTEMPTS=3 \
  RELEASE_PROXY_RETRY_INITIAL_DELAY_SECONDS=1 RELEASE_PROXY_RETRY_MAX_DELAY_SECONDS=4 \
  RELEASE_MANIFEST_PATH="${MANIFEST_PATH}" GIT_REMOTE=origin \
  ./scripts/verify_release.sh v0.2.1 2>&1)
printf '%s\n' "${output}" | grep -F 'attempt 1/3'
printf '%s\n' "${output}" | grep -F 'attempt 1/3 for github.com/abeta-dev/go-app-kit/export@v0.2.1 isolated consumer'
[[ "$(cat "${STATE_FILE}")" == '4' ]]
printf '1\n1\n' | cmp -s - "${SLEEP_LOG}"
grep -F '"verification_status": "verified"' "${MANIFEST_PATH}"
grep -F 'h1:synthetic-module-sum' "${MANIFEST_PATH}"

cat > "${TMP_DIR}/always-fail-go" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == 'list' ]]; then printf '%s\n' 'github.com/abeta-dev/go-app-kit'; exit 0; fi
echo 'synthetic final proxy diagnostic' >&2
exit 1
EOF
chmod +x "${TMP_DIR}/always-fail-go"
set +e
failure_output=$(cd "${TEST_REPO}" && \
  GO_CMD="${TMP_DIR}/always-fail-go" RELEASE_PROXY_RETRY_ATTEMPTS=1 \
  RELEASE_MANIFEST_PATH="${TMP_DIR}/failed-release-manifest.json" GIT_REMOTE=origin \
  ./scripts/verify_release.sh v0.2.1 2>&1)
status=$?
set -e
(( status != 0 ))
printf '%s\n' "${failure_output}" | grep -F 'synthetic final proxy diagnostic'
printf '%s\n' "${failure_output}" | grep -F 'failed after 1 attempts'
grep -F '"verification_status": "failed"' "${TMP_DIR}/failed-release-manifest.json"
grep -F '"failure_stage": "module_proxy"' "${TMP_DIR}/failed-release-manifest.json"

set +e
prerelease_output=$(cd "${TEST_REPO}" && GO_CMD="${TMP_DIR}/always-fail-go" GIT_REMOTE=origin \
  ./scripts/verify_release.sh v0.2.1-rc.1 2>&1)
status=$?
set -e
(( status != 0 ))
if printf '%s\n' "${prerelease_output}" | grep -F 'usage:' >/dev/null; then
  echo 'valid prerelease tag was rejected by parser' >&2
  exit 1
fi

# Nested submodule release tag verification (e.g. mongo/v0.16.0): create a local
# bare remote with a synthetic nested module commit + dual tags (v0.99.0 and
# mongo/v0.99.0) and confirm verify_release.sh verifies both root and submodule
# proxy + isolated consumer builds.
SUBMOD_REMOTE="${TMP_DIR}/submod-remote.git"
SUBMOD_WORK="${TMP_DIR}/submod-work"
git init --bare "${SUBMOD_REMOTE}" >/dev/null
git clone "${SUBMOD_REMOTE}" "${SUBMOD_WORK}" >/dev/null 2>&1
(
  cd "${SUBMOD_WORK}"
  git config user.email "test@abeta.dev"
  git config user.name "Abeta Release Test"
  mkdir -p scripts mongo storage/s3
  cp "${ROOT_DIR}/scripts/verify_release.sh" scripts/verify_release.sh
  chmod +x scripts/verify_release.sh
  cat > scripts/check_version.sh <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x scripts/check_version.sh
  printf 'module github.com/abeta-dev/go-app-kit\n\ngo 1.26.0\n' > go.mod
  printf 'module github.com/abeta-dev/go-app-kit/mongo\n\ngo 1.26.0\n' > mongo/go.mod
  printf 'module github.com/abeta-dev/go-app-kit/storage/s3\n\ngo 1.26.0\n' > storage/s3/go.mod
  git add .
  git commit -m "chore: synthetic multi-module release fixture" >/dev/null
  git tag -a v0.99.0 -m "Release v0.99.0"
  git tag -a mongo/v0.99.0 -m "Release mongo/v0.99.0"
  git tag -a storage/s3/v0.99.0 -m "Release storage/s3/v0.99.0"
  git push origin HEAD v0.99.0 mongo/v0.99.0 storage/s3/v0.99.0 >/dev/null 2>&1
)

FAKE_SUBMOD_GO="${TMP_DIR}/submod-go"
SUBMOD_LOG="${TMP_DIR}/submod-go.log"
cat > "${FAKE_SUBMOD_GO}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FAKE_SUBMOD_LOG"
if [[ "$1" == 'list' ]]; then
  awk '$1 == "module" { print $2; exit }' go.mod
  exit 0
fi
if [[ "$1" == 'mod' && "$2" == 'init' ]]; then
  exit 0
fi
if [[ "$1" == 'mod' && "$2" == 'download' ]]; then
  target="$4"
  path="${target%@*}"
  ver="${target#*@}"
  cat <<JSON
{
  "Path": "${path}",
  "Version": "${ver}",
  "Sum": "h1:synthetic-submod-sum",
  "GoModSum": "h1:synthetic-submod-gomod-sum"
}
JSON
  exit 0
fi
if [[ "$1" == 'get' || "$1" == 'build' ]]; then
  exit 0
fi
echo "unexpected fake submod go invocation: $*" >&2
exit 2
EOF
chmod +x "${FAKE_SUBMOD_GO}"

# 1) Direct nested submodule tag verification: mongo/v0.99.0
(
  cd "${SUBMOD_WORK}"
  GO_CMD="${FAKE_SUBMOD_GO}" FAKE_SUBMOD_LOG="${SUBMOD_LOG}" \
    RELEASE_MANIFEST_PATH="${TMP_DIR}/submod-manifest.json" GIT_REMOTE=origin \
    ./scripts/verify_release.sh mongo/v0.99.0 >/dev/null
)
grep -F '"verification_status": "verified"' "${TMP_DIR}/submod-manifest.json"
grep -F '"module": "github.com/abeta-dev/go-app-kit/mongo"' "${TMP_DIR}/submod-manifest.json"
grep -F '"version": "mongo/v0.99.0"' "${TMP_DIR}/submod-manifest.json"
grep -F 'mod download -json github.com/abeta-dev/go-app-kit/mongo@v0.99.0' "${SUBMOD_LOG}"
grep -F 'get github.com/abeta-dev/go-app-kit/mongo@v0.99.0' "${SUBMOD_LOG}"

# 1b) Direct two-segment nested submodule tag verification: storage/s3/v0.99.0
: > "${SUBMOD_LOG}"
(
  cd "${SUBMOD_WORK}"
  GO_CMD="${FAKE_SUBMOD_GO}" FAKE_SUBMOD_LOG="${SUBMOD_LOG}" \
    RELEASE_MANIFEST_PATH="${TMP_DIR}/s3-submod-manifest.json" GIT_REMOTE=origin \
    ./scripts/verify_release.sh storage/s3/v0.99.0 >/dev/null
)
grep -F '"verification_status": "verified"' "${TMP_DIR}/s3-submod-manifest.json"
grep -F '"module": "github.com/abeta-dev/go-app-kit/storage/s3"' "${TMP_DIR}/s3-submod-manifest.json"
grep -F '"version": "storage/s3/v0.99.0"' "${TMP_DIR}/s3-submod-manifest.json"
grep -F 'mod download -json github.com/abeta-dev/go-app-kit/storage/s3@v0.99.0' "${SUBMOD_LOG}"
grep -F 'get github.com/abeta-dev/go-app-kit/storage/s3@v0.99.0' "${SUBMOD_LOG}"

# 2) Root tag verification also verifies nested submodule tags + proxy + consumers
: > "${SUBMOD_LOG}"
(
  cd "${SUBMOD_WORK}"
  GO_CMD="${FAKE_SUBMOD_GO}" FAKE_SUBMOD_LOG="${SUBMOD_LOG}" \
    RELEASE_MANIFEST_PATH="${TMP_DIR}/root-with-submod-manifest.json" GIT_REMOTE=origin \
    ./scripts/verify_release.sh v0.99.0 >/dev/null
)
grep -F '"verification_status": "verified"' "${TMP_DIR}/root-with-submod-manifest.json"
grep -F 'mod download -json github.com/abeta-dev/go-app-kit@v0.99.0' "${SUBMOD_LOG}"
grep -F 'mod download -json github.com/abeta-dev/go-app-kit/mongo@v0.99.0' "${SUBMOD_LOG}"
grep -F 'get github.com/abeta-dev/go-app-kit/mongo@v0.99.0' "${SUBMOD_LOG}"
grep -F 'mod download -json github.com/abeta-dev/go-app-kit/storage/s3@v0.99.0' "${SUBMOD_LOG}"
grep -F 'get github.com/abeta-dev/go-app-kit/storage/s3@v0.99.0' "${SUBMOD_LOG}"

printf '%s\n' 'verify_release.sh module-root, nested-submodule, consumer retry, diagnostics, manifest, and prerelease tests passed'
