"""Require the cross-SDK gRPC authorization test on source, real pins and public tags."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from pathlib import Path

ROOT = "github.com/fastabc/fastiam"
DIR = "pdp/grpcpdp"
WIRE = ROOT + "/api/gen/authzv1"
TEST = "TestGRPCStoreAuthorityOwnerIDAndOrphanAttributes"


def execute(go, cwd, env, modflags=()):
    args = [go, "test", *modflags, "-mod=readonly", "-race", "-tags=fastiam_cohort",
            "-count=1", "-json", "-run", "^" + TEST + "$", "."]
    result = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE, check=False)
    if result.returncode:
        sys.stderr.buffer.write(result.stdout)
        raise subprocess.CalledProcessError(result.returncode, args)
    # Read the policy from the CI/control checkout, not the downloaded SDK's cache.
    subprocess.run([env.get("FASTRELEASE", "fastrelease"), "assert-tests",
                    "--repo", str(Path(__file__).resolve().parents[1]),
                    "--policy-path", "tools/release-policy.json", "--profile", "grpc", "--input", "-"],
                   input=result.stdout, env=env, check=True)
    print("verified gRPC cohort: " + TEST, file=sys.stderr)


def parse_version(version):
    match = re.fullmatch(r"v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?", version)
    if not match:
        raise ValueError(f"invalid module version: {version!r}")
    return tuple(map(int, match.groups()))


def check_pins(go, cwd, env, published=""):
    manifest = json.loads(subprocess.check_output([go, "mod", "edit", "-json"], cwd=cwd, env=env))
    if manifest["Module"]["Path"] != ROOT + "/" + DIR or manifest.get("Replace"):
        raise ValueError("gRPC SDK must be tested with its actual module and without replaces")
    versions = {r["Path"]: r["Version"] for r in manifest["Require"]}
    root, wire = versions.get(ROOT, ""), versions.get(WIRE, "")
    if not root or not wire or root != wire or (published and root != published):
        raise ValueError(f"gRPC SDK root/wire cohort mismatch: root={root} wire={wire} published={published}")
    if parse_version(root) < (0, 3, 7):
        raise ValueError(f"unexpected gRPC upstream pin: {root}")
    execute(go, cwd, env)


def published(version, go="go"):
    # Immutable historical SDKs before the new contract do not contain this suite.
    if parse_version(version) < (0, 3, 7):
        return
    env = {**os.environ, "GOWORK": "off", "GOTOOLCHAIN": "local", "GOSUMDB": "sum.golang.org",
           "GOPROXY": "https://proxy.golang.org", "GOPRIVATE": "", "GONOSUMDB": "none", "GONOPROXY": "none"}
    target = ROOT + "/" + DIR
    with tempfile.TemporaryDirectory(prefix="fastiam-grpc-consumer-") as tmp:
        archive = json.loads(subprocess.check_output(
            [go, "mod", "download", "-json", target + "@" + version], cwd=tmp, env=env))
        if (archive.get("Path"), archive.get("Version")) != (target, version) or not archive.get("Sum"):
            raise ValueError("public gRPC module archive identity not verified")
        check_pins(go, Path(archive["Dir"]), env, published=version)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise ValueError("usage: grpc_cohort.py SDK_VERSION")
        published(sys.argv[1])
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"gRPC cohort gate: {exc}")
