# Releasing FastIAM

FastIAM has seven publishable Go modules; internal integration-test modules
are never tagged. Use the [maintenance tools](../tools/README.md) as the single
entry point.

## 1. Qualify the candidate

```sh
make test-tools test-all check-contracts check-release-manifests
make test-release-dryrun VERSION=v0.2.0
python3 -B tools/iam.py modules --role sdk --version v0.2.0
python3 -B tools/iam.py release v0.2.0 --dry-run
```

Freeze a signed commit, maintain a unique `## [vX.Y.Z]` CHANGELOG section,
verify the native OS/Go matrix and mandatory PostgreSQL, MySQL and Redis
integration evidence. Synthetic consumer archives qualify the candidate;
they do not prove real published consumption.

## 2. Publish in dependency order

1. Root `vX.Y.Z` and wire module `api/gen/authzv1/vX.Y.Z` have no
   same-repository module requirements. Check each exact target independently.
2. After those versions are actually available, pin each dependent manifest
   to the real upstream version, remove local replaces and tidy using real sums.
   Verify the candidate and commit the manifest changes with a signature.
3. Publish `hasher/argon2`, `coord/redis`, `store/gorm`,
   `sdk/pdpclient` and `pdp/grpcpdp` using their directory-prefixed tags.
   The inventory is authoritative for ordering and dependency closures.

For each target (example: root), before any authorized Git operation:

```sh
python3 -B tools/iam.py check --target . --strict --version v0.2.0
python3 -B tools/iam.py release v0.2.0 --dry-run --target . --ref HEAD --remote origin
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
python3 -B tools/iam.py candidate --target . --version v0.2.0 --published
```

For a dependent module, replace `.` with its directory in the same commands.
After all tags exist, `candidate --target all --version v0.2.0 --published`
validates the exact tagged closures and real independent public consumers,
using their committed fixtures and matching public-proxy and direct-source
checksums; this is the same gate the manual workflow runs. Native and
integration matrix evidence is still required for the tagged source commits.
If any gate fails, stop the affected publication lane; do not report success
from a skipped test. The planner is read-only, not an automatic publisher.

## 3. GitHub release

Use title `vX.Y.Z (SDK)` for the root release and notes extracted from the
unique CHANGELOG section:

```sh
python3 -B tools/iam.py release-notes v0.2.0
```

Create the release only after all intended tags, real consumers and exact-tag
CI are verified. FastIAM has no separate CLI release artifact.
