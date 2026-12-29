# FastIAM release policy and maintenance tools

Use the module’s declared Go floor (root: 1.25.0) or Go 1.27.5 for all modules, `fastrelease` v0.1.5 (for read-only release gates), and
Python 3 (for Go test JSON evidence and Markdown link checks). Invoke commands
from the repository root.

## Contents

- [release-policy.json](release-policy.json) — committed Go SDK/test roles,
  fixture paths, and dependency constraints read via
  `fastrelease check --policy-path tools/release-policy.json`.
- `testdata/` — committed independent consumer fixtures for all eight publishable
  SDK modules.
- [assert_tests.py](assert_tests.py) — verifies `go test -json` logs to ensure
  named suites and subtests actually ran and passed without skips (used by
  `make check-contracts` and live Redis/PostgreSQL/MySQL CI gates).
- [check-imports.go](check-imports.go) — parses non-test Go files across all
  platforms and build tags to reject cross-module `/internal/` imports and
  verify module path prefixes.
- [module_checks.py](module_checks.py) — selects exact Go floors and mandatory pin/source lanes, with a narrow reviewed v0.3.7 two-stage cutover.
- [grpc_cohort.py](grpc_cohort.py) — requires the named gRPC authorization regression on source, published pins and authenticated module archives.
- [source_go.py](source_go.py) — runs satellite source tests with a temporary manifest that resolves same-repository SDKs to the checkout. Keeps tracked pins intact; does not qualify public packages.
- [reviewed_api.py](reviewed_api.py) — checks the exact, reviewed v0.3.5 to v0.3.7 migration against all eight module reports (seven existing + new `authkit/geo`). Later candidates use the native FastRelease decision.
- [doc_links.py](doc_links.py) — validates local file links and GitHub-style
  Markdown heading anchors across tracked and unignored Markdown files
  (excluding `docs/archive/**`).

## Commands

| Command | Purpose |
| --- | --- |
| `make check` | Run `check-zero-deps`, `check-no-reverse-deps`, `check-imports`, `check-contracts`, `tidy-check`, `fmt-check`, `docs-check`, and `test-tools` |
| `make test-source` | Vet and race-test satellites against the current root/wire source with temporary manifests; add `MATCH_GO=1 GO=/path/to/go1.26.0` to restrict this lane to its exact floor |
| `make test-native` | Combined mandatory pin/source lanes without duplicate source runs; add `MATCH_GO=1` to select the exact Go floor |
| `make test-minimum GO=/path/to/go1.26.0` | Exact-floor vet/race against recorded pins; the two v0.3.7-only source-required modules receive full source tests in stage one |
| `make fastrelease-stage-check` | v0.3.7 strict manifest gate: root/wire in stage one, all eight after real v0.3.7 pins; mixed cohorts fail |
| `make check-imports` | Reject cross-module `/internal/` imports and module path mismatches across all build tags |
| `make fmt-check` | Fail if any tracked or unignored Go source (except generated `*.pb.go`) needs `gofmt` |
| `make tidy-check` | Verify `go mod tidy -diff` across the root and all submodules without mutating manifests |
| `make docs-check` | Validate local Markdown links and heading anchors via `tools/doc_links.py` |
| `make tools-check` | Compile Python scripts in memory and lint GitHub workflows with `actionlint` |
| `make test-tools` | Run unit tests for test evidence, documentation links, imports, source overlays and the reviewed API transition |
| `make fastrelease-check` | Development check (`RELEASE_CHECK=1 VERSION=vX.Y.Z` for strict; `PUBLISHED=1 VERSION=vX.Y.Z` for published tag + ancestor check) |
| `make fastrelease-plan` | Preview topological layers and `2+3+3` tag push batches (`FASTRELEASE_VERSION=auto` or `vX.Y.Z`) |
| `make fastrelease-status` | Read-only tag/commit status preview |
| `make fastrelease-prefetch GO=/path/to/go1.25.0` | Warm external caches for SDKs matching `--go` (`--match-go`, or override via `RELEASE_TARGET`; set `FASTRELEASE_EVIDENCE` to record public SumDB evidence and `FASTRELEASE_BASE` to warm a baseline tag) |
| `make fastrelease-candidate GO=/path/to/go1.25.0` | Offline independent consumer verification for matching SDKs (`--match-go`, or `RELEASE_TARGET=all`; pass `FASTRELEASE_EVIDENCE` + `FASTRELEASE_EVIDENCE_SHA256` to supply authenticated external checksum evidence) |
| `make fastrelease-verify VERSION=vX.Y.Z GO=/path/to/go1.25.0` | Published proxy + SumDB + direct VCS provenance check (`--match-go`, or override via `RELEASE_TARGET`) |
| `make fastrelease-api-check API_PREFETCH=1 FASTRELEASE_API_GO=/path/to/go1.27.5` | Concurrent offline public Go API compatibility check against the previous complete SDK cohort (Go 1.26+; optional `API_JOBS=N`, `FASTRELEASE_APIDIFF=/path/to/apidiff`). The [reviewed v0.3.7 transition](../docs/releasing.md) requires a full diff against v0.3.5; later releases default to v0.3.7. |
| `make release-check GO=/path/to/go1.25.0` | Root dependency purity, reverse-dependency and import checks + `fastrelease-check` + `fastrelease-candidate` |
| `make module-matrix` | Print module inventory and Go floors JSON via `fastrelease modules` |
| `python3 -B tools/assert_tests.py FILE SUITE [SUITE/CASE ...]` | Require named test execution and passing evidence from Go JSON |

## CI integration and external evidence

The [CI](../.github/workflows/ci.yml) and
[tag verification](../.github/workflows/verify-sdk-tags.yml) workflows use the
upstream installer Action pinned to its full commit SHA alongside an
independent platform archive SHA-256 (`v0.1.5`). The Action runs `get.sh` and
exports the verified executable path as `FASTRELEASE`. To upgrade, update all
three pins in both workflows. Do not copy the installer here.

CI splits release gates into dedicated jobs:

- `modules` discovers SDK and internal-test Go floors from the committed module inventory. Native Linux/macOS/Windows run `test-native` at every exact minimum and Go 1.27.5. Only the reviewed stage-one Geo/GORM pin combinations use source instead of the incompatible v0.3.5 root; after pinning v0.3.7, all modules require both lanes. Service jobs use the actual Redis or SQL test module’s own Go version.
- `release-gates` runs toolchain-free `fastrelease check`, `plan`, and `status`.
- `checks` runs `make check` and `make tools-check` (`actionlint`).
- `fastrelease` runs once per discovered SDK Go floor, validates the strict manifests for the current phase, and acquires authenticated external checksum evidence into a private directory (`make fastrelease-prefetch`) and passing its trusted `evidence_sha256` to the offline `make fastrelease-candidate` step.
- `api-check` runs independently in parallel on Go 1.27.5 in full lossless mode (`make fastrelease-api-check API_PREFETCH=1`).
- [verify-sdk-tags.yml](../.github/workflows/verify-sdk-tags.yml) checks pushed tags or manual cohorts toolchain-free first, discovers each target's exact Go floor at its tagged commit, and verifies published consumers per Go floor with `cache: false`.

FastRelease owns the generic read-only release checks. FastIAM uses staged
dependency-order publishing (not `same_commit`), so `prepare-checksums` is not
used and historical staged tag cohorts are verified without candidate evidence.
Live Redis/PostgreSQL/MySQL tests, FastUI contract checks, and repository checks
stay in FastIAM. Keep the eight consumer fixtures at their committed paths:
historical tags must be verified against their own fixtures. See the
[release workflow](../docs/releasing.md) for the older-tag policy override.
