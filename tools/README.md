# FastIAM release policy and maintenance tools

Use FastRelease **v0.2.1**, Python 3, Go 1.26.0 (minimum) and Go 1.27.5
(full native suite). Run from the repository root; set `FASTRELEASE` to an
absolute verified binary if it is not on PATH. The [CI installer](../.github/actions/setup-fastrelease/action.yml)
pins the official Action commit and archive SHA-256 **per runner OS/CPU**.
An unreviewed platform fails closed.

## Which checks belong where?

[release-policy.json](release-policy.json) describes eight SDKs, three untagged
internal test modules, eight committed consumer fixtures, root closure, Markdown
version scope and exact Go test evidence. FastRelease owns the frozen-tree
checks, cross-commit tag matrix, evidence parsing and consumer verification.
Retain [doc_links.py](doc_links.py) and [check-imports.go](check-imports.go)
as **working-tree** checks: they also inspect new, uncommitted files that frozen
FastRelease deliberately cannot see.

FastIAM owns [module_checks.py](module_checks.py) (the root/wire graph, exact Go
floor and valid staged pin sets), [source_go.py](source_go.py) (temporary
source overlays), [grpc_cohort.py](grpc_cohort.py) (source, pinned and published
gRPC behavior), and [staged-api-report.jq](staged-api-report.jq) (all SDKs from
the exact staged commit). The old [reviewed API transition](reviewed_api.py)
only applies to its original historical version; never apply it to current API
changes. No project-local release installer, evidence parser or CLI bundle.

| Command | Evidence |
| --- | --- |
| `make check tools-check` | Worktree Go formatting, tidy, Markdown, imports, root graph, vet/build, real FastUI HTTP contract tests, tool tests and actionlint |
| `make module-matrix` | Committed module inventory, roles and Go floors in GitHub matrix format |
| `make test-native` / `make test-native MATCH_GO=1` | Real Go vet/race against recorded module pins and current source at all or exact matching floors |
| `make fastrelease-docs fastrelease-notes fastrelease-imports fastrelease-closure` | Frozen Markdown, SDK notes from CHANGELOG, all-build-tag cross-module imports, root package/module closure (Linux/amd64; prewarm external Go cache) |
| `make fastrelease-check fastrelease-plan fastrelease-status FASTRELEASE_VERSION=auto` | Read-only inventory, DAG and tag-state preview; not permission to publish |
| `make fastrelease-stage-check` | Refuse mixed cohorts: in the v0.4.0 cutover, root/wire first, satellites only after real matching pins |
| `make fastrelease-source GO=/path/to/go1.26.0` | Ordinary push/PR: `qualify --source-mode --version auto`; synthetic version is **not** a formal release candidate |
| `make fastrelease-staged VERSION=vX.Y.Z RELEASE_TARGET=pdp/grpcpdp GO=/path/to/go1.26.0` | Explicit formal staged trial, using the upstream SDKs' actual tags and authenticated sums |
| `make fastrelease-verify VERSION=v0.4.0 GO=/path/to/go1.26.0` | Independent public proxy/SumDB and direct-origin consumption of exact tags, not source HEAD |
| `make fastrelease-api-check API_PREFETCH=1` | Current source against the complete published v0.4.0 baseline; prospective next patch by default. For an explicit candidate set `FASTRELEASE_API_VERSION` and `FASTRELEASE_BASE_VERSION`. Exact reviewed exceptions require both `API_REVIEWED_REPORT` and its independently approved `API_REVIEWED_SHA256`. |
| `fastrelease assert-tests --policy-path tools/release-policy.json --profile sql --input go-test.json` | Validate package-qualified names, subtest completions and package pass; skips/cached/failed tests are not evidence |

The native Linux/macOS/Windows suite, isolated live Redis/PostgreSQL/MySQL
services, ephemeral SQLite/bbolt and mTLS gRPC conformance remain mandatory.
Each tag dispatch validates the exact GitHub event/tag relationship, remote
readback and SDKs at their **own** immutable commits (not a single HEAD).
The published gRPC fixture additionally tests the actual downloaded SDK archive.
For exact-SHA GitHub CI acceptance, `fastrelease ci-evidence collect --policy
FILE --github` collects a draft; verify it with `ci-evidence --policy FILE
--evidence FILE` and independent full-ref/run attestations. A queued job, an
offline fixture or local source rehearsal does not establish green GitHub CI.
Run `make fastrelease-ci-evidence CI_RUN_POLICY=… CI_RUN_EVIDENCE=…` for the
reviewed inputs; add `CI_LIVE=1` for read-only live corroboration.

See the [release workflow](../docs/releasing.md) and
[中文发版说明](../docs/releasing.zh.md). Qualifying a candidate never pushes,
tags, creates a GitHub Release or changes an already-published archive.
