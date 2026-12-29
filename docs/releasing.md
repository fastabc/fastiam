# Releasing FastIAM

FastIAM has eight publishable Go modules; internal integration-test modules
are never tagged. Read-only manifest checks, independent candidate/published
consumer verification, API compatibility checks, and release previews run via
`fastrelease` using [tools/release-policy.json](../tools/release-policy.json)
(see [tools/README.md](../tools/README.md)). Use **FastRelease v0.1.5** for
these gates. In CI, both workflows pin the installer Action to its full commit
SHA and supply an independent SHA-256 for the runner’s release archive. Locally,
put that version on `PATH` or pass `FASTRELEASE=/absolute/path/to/fastrelease`
to Make.

## 1. Qualify the candidate

Run the combined native matrix on Go 1.27.5 and repeat at each exact Go floor.
All compatible recorded module pins and all source cohorts are tested. For
the v0.3.7 cutover only, the first commit deliberately retains v0.3.5 pins.
`authkit/geo` (new Geo fields/prefix helper) and `store/gorm` (new pagination
contract) cannot compile against that older root; their full vet/race suites
use the source cohort until the real v0.3.7 root/wire are pinned. All other
modules keep both lanes. The gate rejects a mixed or replaced SDK cohort;
once the satellite manifests use v0.3.7, every module requires its independent
pin and source lanes, without exception. Tracked manifests must remain tidy
in both stages, and FastRelease independently qualifies all eight candidates
with an isolated module proxy. The SQL and
Redis suites need disposable backends. Without their environment variables
the package tests can pass with those suites skipped. Follow the
`integration-backends` job in [CI](../.github/workflows/ci.yml) and verify
its named tests. The gRPC owner/orphan authorization regression crosses the wire
and root SDKs. `test-source` always requires that named test on the candidate
cohort; once gRPC pins the published v0.3.7 root and wire, it requires it
again using those manifests without local replacements. Tag verification
repeats the test from the authenticated public gRPC archive. An absent or
skipped test does not pass.

```sh
make GOPROXY=direct test-native check tools-check GO=/path/to/go1.27.5
make GOPROXY=direct test-native MATCH_GO=1 GO=/path/to/go1.25.0
make GOPROXY=direct test-native MATCH_GO=1 GO=/path/to/go1.26.0
make fastrelease-check fastrelease-plan fastrelease-status fastrelease-stage-check
```

FastRelease checks committed source. After the final edits, repeat the
release gates on the signed candidate SHA and verify CI for that same SHA.
Confirm that the root uses the published FastKit v0.3.7. Before the first
batch, check only the root and wire manifests in strict mode. The six
dependent SDKs must still reference real v0.3.5 tags until their v0.3.7
upstreams are published.

```sh
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=. VERSION=v0.3.7
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=api/gen/authzv1 VERSION=v0.3.7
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
make fastrelease-api-check API_PREFETCH=1 FASTRELEASE_BASE_VERSION=v0.3.5 FASTRELEASE_API_VERSION=v0.3.7 FASTRELEASE_API_GO=/path/to/go1.27.5
```

**API baseline transition:** v0.3.7 establishes the clean baseline for subsequent
releases, once all eight tags are published. Verify the previous cohort using
the policy from its own immutable root tag. Compare the v0.3.7 candidate
against the complete v0.3.5 cohort; `authkit/geo` is new and has no prior tag.
The only accepted native FastRelease rejection is the
[reviewed v0.3.5 -> v0.3.7 API diff](../tools/reviewed_api.py) (approved dead-code
and duplicate removals, zero `Deprecated` shims; `policy.ResourceConstraint.Discoverable`
and `(*kv.Store).WatchRevisions` preserved). The gate checks every module and
its exact commits, preserves the native JSON report, and rejects missing/extra
changes, skipped modules and execution errors. Do not use `--base none`,
partial targets or `API_SKIP_PIN_ONLY=1` for this transition. The reviewed
GORM additions also include `CurrentSchemaVersion`, the package-level
`VerifySchema`, and `(*Store).VerifySchema` for host-managed migrations. Later versions
use the standard FastRelease decision without an exception.

Maintain one `## [vX.Y.Z]` CHANGELOG section. Include the Go field rename
and the [KV writer cutover](object-store.md) in the release notes. Also record
the fresh SQL Schema v1: prior GORM migration history is not compatible with
this baseline. Use a fresh database or an unused namespace; startup checks
must reject legacy or inconsistent metadata without automatically upgrading,
dropping, or resetting existing data. Verify both clean initialization and
read-only rejection of invalid markers, incomplete table sets and old
migration tables in disposable databases. The baseline records
`meta:schema_version=1` in `sys_kv`, not a migration ledger. Both historical
ledger names (`_<prefix>migrations` and `_<prefix>iam_migrations`) are rejected. The retained
`ApplyMigrations` and `AutoMigrate` initialize this fresh schema idempotently;
`SchemaStatements` is only for hosts that guarantee a fresh namespace and
serialized initialization. MySQL-family DDL can leave partial, unmarked
tables after failure; such namespaces require explicit host handling, never
an automatic reset. FastWorkQ's SQL host follows this boundary; its migrate
and serve entrypoints already use `AutoMigrate` and `VerifySchema`.
FastMesh and FastGate use KV storage, so this SQL cutover does not apply to them.
Verify
the native Linux, macOS and Windows matrix, live backends, PDP over mTLS,
and the FastUI plugin against this checkout. Synthetic consumer archives
do not establish public availability.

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
3. Publish `hasher/argon2`, `coord/redis`, `store/gorm`, `authkit/geo`,
   `sdk/pdpclient` and `pdp/grpcpdp` using their directory-prefixed tags.
   `fastrelease plan` is authoritative for ordering and dependency closures.

Finalize the root README (both languages), CHANGELOG, release instructions
and candidate defaults before publishing the root tag. Check the root and
wire modules against this frozen commit. Only then update the dependent
satellites' published upstream pins and checksums. Verify those exact public
tag archives via Go proxy/SumDB and direct origin; never copy synthetic
candidate checksums into a committed manifest. Preserve the root's archive
while preparing the satellites: do not rewrite the root tag.

For v0.3.7 the native plan splits two dependency layers into three tag pushes:

1. Root and wire (`api/gen/authzv1`).
2. `authkit/geo`, `coord/redis`, `hasher/argon2`.
3. `pdp/grpcpdp`, `sdk/pdpclient`, `store/gorm`.

Batches 2 and 3 share a commit and dependency layer. Publish only after
the corresponding freeze and CI pass; each push has at most three tags.

The tags therefore land on two signed commits. The first carries all source,
documentation and root/wire manifests; its satellites still pin v0.3.5 and
receive only `v0.3.7` and `api/gen/authzv1/v0.3.7`. Once both are public,
a second commit changes only the six satellite manifests to the published
v0.3.7 FastIAM upstreams (FastKit is already pinned to v0.3.7) with real
checksums. Batches two and three are tagged on that second commit.

For each target (example: root), before any authorized Git operation:

```sh
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=. VERSION=v0.3.7
fastrelease status --repo . --policy-path tools/release-policy.json \
  --version v0.3.7 --target . --remote-readback
```

If Git rewrites the GitHub URL to a local SSH alias, add
`--ssh-config "$HOME/.ssh/config"` to the preview. For signed commits, pass
`--allowed-signers "$(git config --path --get gpg.ssh.allowedSignersFile)"`
and `--principal "$SIGNING_PRINCIPAL"` with the expected signer identity.
Check the JSON fields even on a zero exit code. Require a matched origin,
verified signature and a definite remote state. An unknown remote state
cannot establish that the tag is available.

Configure a verified remote first if none exists. Inspect the exact commit,
signatures, existing references and CI evidence. Tag and push only with
explicit approval, using signed annotated tags. Do not force-update an existing
published version. Push at most three tags per operation: GitHub does not
trigger push workflows when more than three tags are pushed together. If the
workflow was not triggered, use **Verify SDK Tags** with the existing version
(read-only `workflow_dispatch`); never delete or move the tags to retrigger CI.
Once a tag is available, validate real downstream use:

```sh
make fastrelease-verify RELEASE_TARGET=. VERSION=v0.3.7 GO=/path/to/go1.25.0
```

For a dependent module, replace `.` with its directory and use the Go floor
declared at its tag. After all tags exist, run `make fastrelease-check
PUBLISHED=1 VERSION=v0.3.7`, then `make fastrelease-verify VERSION=v0.3.7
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

Use the bare version `vX.Y.Z` (no SDK suffix) for the root release, with notes
from the unique `## [vX.Y.Z]` section in [CHANGELOG.md](../CHANGELOG.md). Preview the release
metadata read-only via:

```sh
fastrelease publish --repo . --policy-path tools/release-policy.json \
  --version v0.3.7 --release-title v0.3.7 --remote-readback
```

Create the release only after all intended tags, real consumers and exact-tag
CI are verified. FastIAM has no separate CLI release artifact.
