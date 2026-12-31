# Releasing FastIAM v0.4.0

All eight publishable SDKs target v0.4.0 and Go 1.26.0. FastKit v0.4.0
is a published upstream. The three internal integration-test modules are
never tagged. Use FastRelease v0.1.5 and the committed [release policy](../tools/release-policy.json),
with [maintenance commands](../tools/README.md). A candidate is not a public release.

## Qualify the candidate

Finalize current README(s), CHANGELOG, API and installation examples before
freezing the root SDK; specify the entire module cohort in advance. Verify
native vet/race at Go 1.26.0 and 1.27.5, source and actual recorded pin lanes,
all eight independent consumer fixtures, API diff against the previous complete
published cohort, and the FastUI IAM and auth-ui contracts. Redis, PostgreSQL
and MySQL need real disposable services; skipped tests do not establish runtime
conformance. The SQLite/bbolt integration tests use isolated local data.
The gRPC cohort test exercises real mTLS on loopback.

```sh
make test-native check tools-check GO=/path/to/go1.27.5
make test-native MATCH_GO=1 GO=/path/to/go1.26.0
make fastrelease-check fastrelease-plan fastrelease-status fastrelease-stage-check
make fastrelease-api-check API_PREFETCH=1 FASTRELEASE_API_GO=/path/to/go1.27.5
```

On the exact signed candidate, check every independent SDK at Go 1.26.0
using authenticated evidence in a private temporary directory:

```sh
evidence_dir="$(mktemp -d)"
trap 'rm -rf "$evidence_dir"' EXIT
export FASTRELEASE_EVIDENCE="$evidence_dir/external.json"
go_bin=/path/to/go1.26.0
report="$(make -s fastrelease-prefetch GO="$go_bin" VERSION=v0.4.0)"
digest="$(printf '%s' "$report" | jq -er '.evidence_sha256')"
make fastrelease-candidate GO="$go_bin" VERSION=v0.4.0 FASTRELEASE_EVIDENCE_SHA256="$digest"
```

Root requires only FastKit. Keep SQL drivers outside GORM SDK and preserve the
fresh SQL Schema v1 marker, read-only validation and no automatic reset; use
a fresh database or unused namespace. Preserve KV authority/fencing and
[object-store writer isolation](object-store.md). Never use a synthetic
checksum as a published module pin.

## Staged SDK publication (after explicit authorization)

| Stage | v0.4.0 tags | Dependency prerequisite |
| --- | --- | --- |
| 1 | `v0.4.0`, `api/gen/authzv1/v0.4.0` | FastKit already published; no same-repo SDK requirements |
| 2 | `authkit/geo/v0.4.0`, `coord/redis/v0.4.0`, `hasher/argon2/v0.4.0` | Root available and verified |
| 3 | `pdp/grpcpdp/v0.4.0`, `sdk/pdpclient/v0.4.0`, `store/gorm/v0.4.0` | Root and wire available and verified |

Stages 2 and 3 share the second signed commit. Initially retain the last
published upstream pins; the candidate source overlay is temporary.
After stage 1, update only satellite go.mod/go.sum to the actual published
v0.4.0 upstreams and real checksums, then repeat full CI and strict gate on the
new SHA. Never modify the frozen root archive to prepare satellites. The
staged policy does not use same-commit checksum preparation.

```sh
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=. VERSION=v0.4.0
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=api/gen/authzv1 VERSION=v0.4.0
fastrelease status --repo . --policy-path tools/release-policy.json --version v0.4.0 --target . --remote-readback
```

Verify SSH signing and exact SHA CI; remote state must be definite and tags
immutable. Use the configured allowed-signers and expected signing principal;
for SSH aliases provide the verified SSH config. Push at most three tags per
operation so GitHub runs Verify SDK Tags. After each stage verify actual public
Go proxy, SumDB and direct-origin consumers. For the complete cohort:

```sh
make fastrelease-check PUBLISHED=1 VERSION=v0.4.0
make fastrelease-verify VERSION=v0.4.0 GO=/path/to/go1.26.0
fastrelease publish --repo . --policy-path tools/release-policy.json --version v0.4.0 --release-title v0.4.0 --remote-readback
```

All eight tag identities, remote CI and real consumer results must pass before
creating the bare SDK Release `v0.4.0` from [CHANGELOG](../CHANGELOG.md).
There is no independent CLI release. Historical tags retain their own policy,
fixtures and immutable source. A manual Verify SDK Tags run is read-only,
not permission to retag. FastUI remains a separate repository.
