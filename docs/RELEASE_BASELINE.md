# Release Baseline

This repository's source checkout and its published module releases are distinct
artifacts. Do not infer a release from a version-like tag name, and never move,
delete, or recreate an existing tag or GitHub release.

## Current Automated Release Baseline (`github.com/abeta-dev/go-app-kit`)

The scheduled workflow [`.github/workflows/release-baseline.yml`](../.github/workflows/release-baseline.yml)
and local command `./scripts/verify_release_baseline.sh` verify the **latest
published `vX.Y.Z` release declared in `CHANGELOG.md`** (overridable via
`RELEASE_BASELINE_VERSION`) and its `go.mod`-pinned `abeta-dev` companion
dependencies (`github.com/abeta-dev/go-libs` and
`github.com/abeta-dev/go-fintech-india`):

1. **Historical Git Tag Immutability**: Confirms legacy pre-migration remote tag
   objects `v0.2.1` (`277ad0741cd723d8c2c445b24dec5608cf1a1c3b` → commit
   `bbb29710fd5622023b9b30bd3c9151d4d5517832`) and lightweight `v0.3.0`
   (`a4501b6ee165c475811e6e3c43dab9b20907d25e`) remain untouched on `origin`.
2. **Annotated Release Tag Parity**: Verifies the latest published release tag
   on `origin` is an annotated tag whose dereferenced commit matches the commit
   served by `proxy.golang.org` and whose `go.mod` SHA-256 matches the proxy
   `.mod` artifact byte-for-byte.
3. **Proxy & SumDB Integrity**: Downloads `github.com/abeta-dev/go-app-kit` and
   its `go.mod`-pinned `github.com/abeta-dev/go-libs` and
   `github.com/abeta-dev/go-fintech-india` versions into a fresh `GOMODCACHE`
   with `GOWORK=off`, verifying `proxy.golang.org` archives against
   `sum.golang.org` (`h1:` module and `go.mod` checksums).
4. **Isolated Downstream Consumer Build**: Creates a clean temporary module with
   `GOWORK=off`, fetches the published `export` package from `proxy.golang.org`,
   builds a real consumer binary, and verifies neither `go.mod` nor `go.sum`
   references the source checkout.

## Historical Pre-Migration Artifacts (`github.com/umesh0492/*`, Captured 2026-09-17)

Prior to the organization namespace migration from `github.com/umesh0492/*` to
`github.com/abeta-dev/*` (completed in `v0.5.0`), the initial immutable module
baselines below were captured on `2026-09-17`. Their git tag objects remain
immutable on `origin`; their proxy zip SHA-256 and `h1:` directory sums belong
specifically to the historical `github.com/umesh0492/*` module path prefix:

| Historical Module Path | Version | Remote tag form | Tagged commit | Proxy archive SHA-256 | SumDB module checksum |
| --- | --- | --- | --- | --- | --- |
| `github.com/umesh0492/go-app-kit` | `v0.2.1` | annotated (`277ad0741cd723d8c2c445b24dec5608cf1a1c3b`) | `bbb29710fd5622023b9b30bd3c9151d4d5517832` | `11c92c0eabf36fefe0b0a38eceebe8d3f311cda8b72e27edf479a3a64192d325` | `h1:fIcEZxtHfIsYSfaoZPN5+xMGRh6WGltgBMNmkix+mx0=` |
| `github.com/umesh0492/go-app-kit` | `v0.3.0` | lightweight | `a4501b6ee165c475811e6e3c43dab9b20907d25e` | `52036d15c805f2f10f795e868abbe32248f71e210c6f4213524f2a464c1806f4` | `h1:vxh+SnwkUot1nLkWKDUBuhLfEPI877ABFxjOfYYdTiY=` |
| `github.com/umesh0492/go-app-kit` | `v0.3.1` | lightweight | `815823212936738de790eba35118c36acdecfea1` | cached proxy entry (release truth-gate failure) | cached sumdb entry |
| `github.com/umesh0492/go-libs` | `v0.3.0` | annotated (verified in its baseline) | `69e9b0857997380907ad53ec220d36baadbe53e3` | verified in go-libs baseline | `h1:B6rPK2M7OdXc5a3Q8xsxUvJawgf/C4nJVG1KvHwpyXg=` |
| `github.com/umesh0492/go-fintech-india` | `v0.2.3` | lightweight (verified in its baseline) | `55888b8fb529bb6379eb96f9a04ce649b7a08b90` | `17b5e66a4f1164cabca95e4bfef849b956162552f32db7e2e7ea6d57b30f8504` | `h1:f2QB8HdhsxaCRFvu0HWQmu55rqPtxA6/kliAYIYNqtU=` |

The `v0.3.0` tag is a legitimate immutable published artifact, but it points to
`a4501b6`, which predates main's `v0.2.0` and annotated `v0.2.1` commits. It is
not a release of the current main-line source. Consumers of the source checkout
must not be told to use it, and a release must not overwrite it.

The `v0.3.1` tag is an immutable remote artifact pointing to commit `8158232`.
It tripped the release workflow truth gate because commit `8158232` was tagged
before `CHANGELOG.md` and `README.md` were updated to `v0.3.1`. Because Go
module proxies cache tags immutably, `v0.3.1` cannot be re-pointed or
overwritten; reconciliation was published monotonically as `v0.3.2` and all
subsequent `abeta-dev` releases follow strict tag-readiness guardrails
(`scripts/check_tag_readiness.sh`, `scripts/git-hooks/pre-push`, and
`make tag-release`).

## Dependency Baseline

The current source requires only verified published dependencies:

- `github.com/abeta-dev/go-libs`
- `github.com/abeta-dev/go-fintech-india`

There are no `replace` directives in `go.mod`. Use a caller-owned `go.work` file
for local companion development rather than editing the published module graph.

## Verification

Run the following from the repository root:

```bash
./scripts/check_version.sh
./scripts/verify_release_baseline.sh
```

`check_version.sh` is deterministic and runs on every pull request: it checks
version, documentation, package inventory, guardrails, and `100.0%` statement
coverage against the checkout. `verify_release_baseline.sh` performs live
immutable remote-tag, proxy `.info`/`.mod`/`.zip`, `sum.golang.org`, and
isolated `GOWORK=off` consumer verification. It runs on the weekly scheduled
and manual `Verify Published Release Baseline` workflow.

For a new release, invoke `./scripts/verify_release.sh vX.Y.Z` after the tag
has been pushed and the module proxy has resolved it. The release workflow uses
that script's bounded, fresh-cache proxy retries and writes `release-manifest.json`
as an immutable GitHub Release asset.
