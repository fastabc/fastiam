# Releasing FastIAM

FastIAM has seven publishable Go modules; internal integration-test modules
are never tagged. Read-only manifest checks, independent candidate/published
consumer verification, API compatibility checks, and release previews run via
`fastrelease` using [tools/release-policy.json](../tools/release-policy.json)
(see [tools/README.md](../tools/README.md)). Use **FastRelease v0.1.5** for
these gates. In CI, both workflows pin the installer Action to its full commit
SHA and supply an independent SHA-256 for the runner’s release archive. Locally,
put that version on `PATH` or pass `FASTRELEASE=/absolute/path/to/fastrelease`
to Make.

## 1. Qualify the candidate

```sh
make test-all test-source check tools-check
make fastrelease-check fastrelease-plan fastrelease-status
```

For each distinct SDK Go floor reported by `make module-matrix` (currently
Go 1.25.0 and Go 1.26.0), warm external caches and run offline consumer qualification. When
passing authenticated external dependency evidence, keep the evidence file in a
private directory and pass the `evidence_sha256` returned by the trusted
prefetch report to the offline candidate step with the same commit, policy,
version, target selection, and Go binary:

```sh
set -eu
evidence_dir="$(mktemp -d)"
trap 'rm -rf "$evidence_dir"' EXIT
for floor in 1.25.0 1.26.0; do
  go_bin="/path/to/go$floor"
  export FASTRELEASE_EVIDENCE="$evidence_dir/$floor.json"
  report="$(make -s fastrelease-prefetch GO="$go_bin")"
  digest="$(printf '%s' "$report" | jq -er '.evidence_sha256')"
  make fastrelease-candidate GO="$go_bin" FASTRELEASE_EVIDENCE_SHA256="$digest"
done
unset FASTRELEASE_EVIDENCE
```

Run public Go API compatibility checks with Go 1.26+ (CI uses Go 1.27.5 in
full lossless mode via a standalone parallel job):

```sh
make fastrelease-api-check API_PREFETCH=1 FASTRELEASE_BASE_VERSION=v0.3.1 FASTRELEASE_API_VERSION=v0.3.5 FASTRELEASE_API_GO=/path/to/go1.27.5
```

**API baseline transition:** v0.3.5 establishes the baseline for subsequent
releases, once all seven tags are published. It does not compare against itself:
its candidate is compared against the complete v0.3.1 cohort. Consumers must
replace `Runtime.IAM` with `Runtime.Identity`. The only accepted native
FastRelease rejection is the [reviewed root API diff](../tools/reviewed_api.py);
the six satellites must have no public API changes. The gate checks every
module and its exact commits, preserves the native JSON report, and rejects
missing/extra changes, skipped modules and execution errors. Do not use
`--base none`, partial targets or `API_SKIP_PIN_ONLY=1` for this transition.
Later versions use the standard FastRelease decision without an exception.

Freeze a signed commit, maintain a unique `## [vX.Y.Z]` CHANGELOG section,
verify the native OS/Go matrix and mandatory PostgreSQL, MySQL and Redis
integration evidence. Synthetic consumer archives qualify the candidate;
they do not prove real published consumption.

## 2. Publish in dependency order

FastIAM publishes in staged dependency order (without `same_commit`), so
`fastrelease prepare-checksums` does not apply and historical staged tag cohorts
are verified without candidate evidence.

1. Root `vX.Y.Z` and wire module `api/gen/authzv1/vX.Y.Z` have no
   same-repository module requirements. Check each exact target independently.
2. After those versions are actually available, pin each dependent manifest
   to the real upstream version and tidy using real sums. Published SDK
   manifests must not contain local replaces; internal test-only fixtures
   retain their intentional local replacements. Verify the candidate and
   commit the manifest changes with a signature.
3. Publish `hasher/argon2`, `coord/redis`, `store/gorm`,
   `sdk/pdpclient` and `pdp/grpcpdp` using their directory-prefixed tags.
   `fastrelease plan` is authoritative for ordering and dependency closures.

Finalize the root README (both languages), CHANGELOG, release instructions
and candidate defaults before publishing the root tag. Check the root and
wire modules against this frozen commit. Only then update the dependent
satellites' published upstream pins and checksums. Verify those exact public
tag archives via Go proxy/SumDB and direct origin; never copy synthetic
candidate checksums into a committed manifest. Preserve the root's archive
while preparing the satellites: do not rewrite the root tag.

For v0.3.5 the actual dependency graph yields three tag-push batches:
root + wire; Redis + Argon2 + gRPC server; PDP client + GORM.
The last two batches share the same dependency layer. Publish only after
the corresponding freeze and CI pass; each batch has at most three tags.

For each target (example: root), before any authorized Git operation:

```sh
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=. VERSION=v0.3.5
fastrelease status --repo . --policy-path tools/release-policy.json \
  --version v0.3.5 --target . --remote-readback
```

Configure a verified remote first if none exists. Inspect the exact commit,
signatures, existing references and CI evidence. Tag and push only with
explicit approval, using signed annotated tags. Do not force-update an existing
published version. Push at most three tags per operation: GitHub does not
trigger push workflows when more than three tags are pushed together. If the
workflow was not triggered, use **Verify SDK Tags** with the existing version
(read-only `workflow_dispatch`); never delete or move the tags to retrigger CI.
Once a tag is available, validate real downstream use:

```sh
make fastrelease-verify RELEASE_TARGET=. VERSION=v0.3.5 GO=/path/to/go1.25.0
```

For a dependent module, replace `.` with its directory and use the Go floor
declared at its tag. After all tags exist, run `make fastrelease-check
PUBLISHED=1 VERSION=v0.3.5`, then `make fastrelease-verify VERSION=v0.3.5
GO=/path/to/go<floor>` once each with Go 1.25.0 and 1.26.0 to validate the
exact tagged closures, ancestry, and real independent public consumers using
their committed fixtures and matching public-proxy and direct-source checksums.
For older tags such as `v0.2.0` that predate the policy file, run those two Make
commands from a reviewed checkout with `FASTRELEASE_POLICY_REF=HEAD`. Only the
policy is borrowed; module source and consumer fixtures still come from the
original tags. Manual **Verify SDK Tags** applies this fallback if the policy
file is absent. Do not retag historical modules.

**Verify SDK Tags** runs `fastrelease` automatically on tag pushes
(`v*`, `**/v*`) and manually for full published cohorts. It runs toolchain-free
manifest checks and remote readback first, discovers each target's exact Go
floor from its tagged commit, and verifies public consumers with `cache: false`.
Native and integration matrix evidence is still required for the tagged source
commits. If any gate fails, stop the affected publication lane; do not report
success from a skipped test. `fastrelease` is read-only and never modifies Git
refs or releases.

## 3. GitHub release

Use title `vX.Y.Z (SDK)` for the root release and notes from the unique
`## [vX.Y.Z]` section in [CHANGELOG.md](../CHANGELOG.md). Preview the release
metadata read-only via:

```sh
fastrelease publish --repo . --policy-path tools/release-policy.json \
  --version v0.3.5 --remote-readback
```

Create the release only after all intended tags, real consumers and exact-tag
CI are verified. FastIAM has no separate CLI release artifact.
