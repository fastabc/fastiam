# FastIAM maintenance tools

Use Python 3 and Go 1.25.0 or newer. Invoke commands from the repository root.

| Command | Purpose |
| --- | --- |
| `python3 -B tools/iam.py modules --json` | Discover modules, roles and internal dependencies |
| `python3 -B tools/iam.py check` | Check development manifests |
| `python3 -B tools/iam.py check --target . --strict --version v0.2.0` | Check the exact release target and its dependency closure |
| `python3 -B tools/iam.py tag --name pdp/grpcpdp/v0.2.0` | Resolve a tag to its module and version |
| `python3 -B tools/iam.py candidate --target all --version v0.2.0 --worktree` | Verify independent local candidate consumers |
| `python3 -B tools/iam.py candidate --target . --version v0.2.0 --published` | Verify a real published SDK against its local tag |
| `python3 -B tools/iam.py candidate --target all --version v0.2.0 --published` | Verify all SDKs in the root version-tag inventory |
| `python3 -B tools/iam.py release-notes v0.2.0` | Read the unique changelog section |
| `python3 -B tools/iam.py release v0.2.0 --dry-run` | Preview the release graph without changing Git refs |
| `python3 -B tools/iam.py assert-tests FILE SUITE [SUITE/CASE ...]` | Require named test execution and passing evidence from Go JSON |
| `make test-tools` | Run maintenance tool regressions |

The candidate defaults to frozen HEAD; `--ref SHA` selects a different commit
and `--worktree` explicitly selects local changes. Candidate archives and
synthetic sums stay in temporary directories. Published verification uses real
public Go proxy and checksum database downloads for the independent race test,
then fresh direct downloads of the exact same-repository SDK versions for
source provenance and matching checksums. Each SDK uses the fixture from its
immutable tag; `--target all` discovers the SDK inventory from the root tag,
not the current checkout. All exact version tags must be available locally.

The release planner does not tag, push, or create GitHub Releases. Explicit
`--remote origin` checks existing references on a configured remote. A missing
remote or failed query is not proof of absence. See [release workflow](../docs/releasing.md).
