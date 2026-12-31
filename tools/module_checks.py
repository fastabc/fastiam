"""Native/source testing for FastIAM's staged SDK release; never test a mixed cohort."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

if __package__:
    from . import source_go
else:
    import source_go

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = "v0.4.0"
PREVIOUS = "v0.3.7"
# Exact dependency graph for the staged SDK release. No mixed cohort.
SDK_DEPS = {
    ".": set(), "api/gen/authzv1": set(),
    "authkit/geo": {"."}, "coord/redis": {"."}, "hasher/argon2": {"."},
    "pdp/grpcpdp": {".", "api/gen/authzv1"}, "sdk/pdpclient": {"api/gen/authzv1"},
    "store/gorm": {"."},
}


def load(go, root, env):
    policy = json.loads((root / "tools/release-policy.json").read_text(encoding="utf-8"))
    manifests = {}
    for directory in sorted(policy["roles"]):
        manifests[directory] = json.loads(subprocess.check_output(
            [go, "mod", "edit", "-json"], cwd=root / directory, env=env))
    # Every manifest is tested even if an unclassified module was added.
    found = {p.parent.relative_to(root).as_posix() for p in root.rglob("go.mod") if ".git" not in p.parts}
    if set(manifests) != found:
        raise ValueError(f"module inventory mismatch: {set(manifests) ^ found}")
    return policy, manifests


def stage(version, policy, manifests):
    if version != CANDIDATE:
        # This is not a generic permission to omit pinned tests.
        return "normal"
    paths = {policy["module"] + ("/" + d if d != "." else ""): d
             for d, role in policy["roles"].items() if role == "sdk"}
    if set(paths.values()) != set(SDK_DEPS):
        raise ValueError(f"{version}: SDK inventory changed; review the release plan")
    if any(manifest["Go"] != "1.26.0" for manifest in manifests.values()):
        raise ValueError(f"{version}: every module must declare Go 1.26.0")
    cohort_pins = set()
    for path, directory in paths.items():
        manifest = manifests[directory]
        if manifest["Module"]["Path"] != path or manifest.get("Replace"):
            raise ValueError(f"{directory}: unexpected SDK path or replace")
        deps = {paths[r["Path"]]: r["Version"] for r in manifest.get("Require") or []
                if r["Path"] in paths}
        if set(deps) != SDK_DEPS[directory]:
            raise ValueError(f"{directory}: unexpected intra-SDK dependency graph")
        cohort_pins.update(deps.values())
    if cohort_pins == {PREVIOUS}:
        return "root-wire-first"
    if cohort_pins == {CANDIDATE}:
        return "all-published-pins"
    raise ValueError(f"{version} SDKs must use one complete {PREVIOUS} or {CANDIDATE} cohort; got {sorted(cohort_pins)}")


def run(go, version, mode, minimum=False, submodules=False, root=ROOT):
    env = {**os.environ, "GOWORK": "off", "GOTOOLCHAIN": "local"}
    policy, manifests = load(go, root, env)
    phase = stage(version, policy, manifests)
    if mode == "stage":
        print(phase)
        return
    floor = subprocess.check_output([go, "env", "GOVERSION"], cwd=root, env=env,
                                    text=True).strip().removeprefix("go")
    count = 0
    for directory, manifest in manifests.items():
        if directory == "." and (submodules or mode == "source"):
            continue
        if minimum and manifest["Go"] != floor:
            continue
        count += 1
        if mode != "source":
            print(f"=== pinned ({phase}): {directory} ===", flush=True)
            subprocess.run([go, "vet", "-mod=readonly", "./..."], cwd=root / directory, env=env, check=True)
            if mode != "vet":
                subprocess.run([go, "test", "-mod=readonly", "-race", "-count=1", "./..."],
                               cwd=root / directory, env=env, check=True)
        if directory != "." and mode in {"native", "source"}:
            print(f"=== source: {directory} ===", flush=True)
            source_go.run(directory, "vet" if mode == "vet" else "check", [], go, root)
    if not count:
        raise ValueError(f"no modules selected for Go {floor}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--go", default="go")
    ap.add_argument("--version", required=True)
    ap.add_argument("--minimum", action="store_true")
    ap.add_argument("--submodules", action="store_true")
    ap.add_argument("mode", choices=["stage", "pinned", "native", "source", "vet"])
    opts = ap.parse_args()
    go = shutil.which(opts.go)
    if not go:
        ap.error("Go executable not found")
    try:
        run(str(Path(go).absolute()), opts.version, opts.mode, opts.minimum, opts.submodules)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"module checks: {exc}")


if __name__ == "__main__":
    main()
