"""Test a satellite against checked-out SDKs without changing its published pins."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

if __package__:
    from . import grpc_cohort
else:
    import grpc_cohort


ROOT = Path(__file__).resolve().parents[1]


def sdk_paths(root, policy):
    """Derive module paths from the release policy, never from a network lookup."""
    return {
        policy["module"] + ("/" + d if d != "." else ""): (root / d).resolve()
        for d, role in policy["roles"].items()
        if role == "sdk"
    }


def run(module, command, args, go, root=ROOT):
    policy = json.loads((root / "tools/release-policy.json").read_text(encoding="utf-8"))
    if module not in policy["roles"]:
        raise ValueError(f"unknown FastIAM module: {module}")
    if command not in {"check", "test", "vet"} or (command != "test" and args):
        raise ValueError("use 'check' or 'vet' with no flags, or 'test' with go test flags")
    source = (root / module).resolve()
    env = {**os.environ, "GOTOOLCHAIN": "local", "GOWORK": "off"}
    with tempfile.TemporaryDirectory(prefix="fastiam-candidate-") as tmp:
        manifest = Path(tmp) / "source.mod"
        shutil.copyfile(source / "go.mod", manifest)
        if (source / "go.sum").exists():
            shutil.copyfile(source / "go.sum", manifest.with_suffix(".sum"))

        def invoke(*parts, prepare=False):
            # Only the test process may emit JSON to stdout; keep preparation separate.
            subprocess.run([go, *parts], cwd=source, env=env, check=True,
                           stdout=sys.stderr if prepare else None)

        modflag = "-modfile=" + str(manifest)
        replace = ["-replace=" + path + "=" + str(local)
                   for path, local in sdk_paths(root, policy).items() if local != source]
        invoke("mod", "edit", modflag, *replace, prepare=True)
        invoke("mod", "tidy", modflag, prepare=True)
        if command in {"check", "vet"}:
            invoke("vet", modflag, "-mod=readonly", "./...")
            if command == "vet":
                return
            args = ["-race", "-count=1", "./..."]
        invoke("test", modflag, "-mod=readonly", *args)
        if command == "check" and module == grpc_cohort.DIR:
            grpc_cohort.execute(go, source, env, [modflag])
            grpc_cohort.check_pins(go, source, env)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--go", default="go")
    ap.add_argument("module")
    ap.add_argument("command", choices=["test", "check", "vet"])
    ap.add_argument("args", nargs=argparse.REMAINDER)
    opts = ap.parse_args()
    go = shutil.which(opts.go)
    if go is None:
        ap.error("Go executable not found: " + opts.go)
    try:
        run(opts.module, opts.command, opts.args, str(Path(go).absolute()))
    except ValueError as err:
        ap.error(str(err))
    except subprocess.CalledProcessError as err:
        return err.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
