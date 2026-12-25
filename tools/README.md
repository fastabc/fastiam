# FastIAM release policy and test evidence tools

Use Go 1.25.0 or newer, `fastrelease` v0.1.3 (for read-only release gates), and
Python 3 (for Go test JSON evidence verification). Invoke commands from the
repository root.

## Contents

- [release-policy.json](release-policy.json) — committed Go SDK/test roles,
  fixture paths, and dependency constraints read via
  `fastrelease check --policy-path tools/release-policy.json`.
- `testdata/` — committed independent consumer fixtures for all seven publishable
  SDK modules.
- [assert_tests.py](assert_tests.py) — verifies `go test -json` logs to ensure
  named suites and subtests actually ran and passed without skips (used by
  `make check-contracts` and live Redis/PostgreSQL/MySQL CI gates).

## Commands

| Command | Purpose |
| --- | --- |
| `make fastrelease-check` | Development check (`RELEASE_CHECK=1 VERSION=vX.Y.Z` for strict; `PUBLISHED=1 VERSION=vX.Y.Z` for published tag + ancestor check) |
| `make fastrelease-plan` | Preview topological layers and `2+3+2` tag push batches (`FASTRELEASE_VERSION=auto` or `vX.Y.Z`) |
| `make fastrelease-status` | Read-only tag/commit status preview |
| `make fastrelease-prefetch GO=/path/to/go1.25.0` | Explicitly warm external + baseline module caches (`--network`) |
| `make fastrelease-candidate GO=/path/to/go1.25.0` | Offline independent consumer verification across 7/7 SDK fixtures |
| `make fastrelease-verify VERSION=vX.Y.Z GO=/path/to/go1.25.0` | Published proxy + SumDB + direct VCS provenance check |
| `make fastrelease-api-check FASTRELEASE_API_GO=/path/to/go1.27.5` | Frozen public Go API compatibility check against `latest` (`next-minor` / `next-patch`, requires Go 1.26+) |
| `make release-check GO=/path/to/go1.25.0` | Root dependency purity and reverse-dependency checks + `fastrelease-check` + `fastrelease-candidate` |
| `make module-matrix` | Print module inventory JSON via `fastrelease modules` |
| `python3 -B tools/assert_tests.py FILE SUITE [SUITE/CASE ...]` | Require named test execution and passing evidence from Go JSON |
| `make test-tools` | Run unit tests for `assert_tests.py` |

The [CI](../.github/workflows/ci.yml) and [tag verification](../.github/workflows/verify-sdk-tags.yml) workflows use the upstream installer Action. They pin its full commit SHA separately from the release version and platform archive SHA-256. The Action runs `get.sh` and exports the verified executable path as `FASTRELEASE`. To upgrade, update all three pins in both workflows. Do not copy the installer here.

FastRelease owns the generic read-only release checks. The live Redis/PostgreSQL/MySQL tests, FastUI contract checks and their evidence stay in FastIAM. Keep the seven consumer fixtures at their committed paths: historical tags must be verified against their own fixtures. See the [release workflow](../docs/releasing.md) for the older-tag policy override.
