#!/usr/bin/env python3
"""FastIAM repository maintenance: module inventory, checks and release previews."""

import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import inventory
import release


ROOT = Path(__file__).resolve().parents[1]


def main(argv=None, root=ROOT):
    argv = list(sys.argv[1:] if argv is None else argv)
    # Pass the full command's arguments to the separately owned tools.
    if argv and argv[0] == "candidate":
        import candidate
        return candidate.main(argv[1:], root) or 0
    if argv and argv[0] == "assert-tests":
        import assert_tests
        return assert_tests.main(argv[1:]) or 0
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    modules = commands.add_parser("modules", help="discover actual module manifests")
    modules.add_argument("--json", action="store_true", help="print structured module records")
    modules.add_argument("--format", choices=("json", "dirs"), default="json")
    modules.add_argument("--role", choices=("sdk", "integration"))
    modules.add_argument("--release-only", action="store_true")
    modules.add_argument("--ref", help="inspect a frozen Git commit")
    modules.add_argument("--version", help="construct exact SDK tags")
    check = commands.add_parser("check", help="validate the developer graph or exact target closure")
    check.add_argument("--target", action="append", default=[])
    check.add_argument("--strict", action="store_true")
    check.add_argument("--version")
    check.add_argument("--tag", help="validate the exact SDK target/version from a Git tag name")
    check.add_argument("--ref")
    tags = commands.add_parser("tag", help="parse an exact known SDK tag; does not create tags")
    tags.add_argument("--name", required=True)
    tags.add_argument("--ref")
    notes = commands.add_parser("release-notes", help="extract the unique SDK version section")
    notes.add_argument("version")
    notes.add_argument("--ref")
    plan = commands.add_parser("release", help="read-only phased SDK publication plan")
    plan.add_argument("version")
    plan.add_argument("--dry-run", action="store_true", help="default; never modifies Git refs or releases")
    plan.add_argument("--target", help="compare this target's existing tag with the exact candidate commit")
    plan.add_argument("--ref", help="inspect a frozen Git commit")
    plan.add_argument("--remote", help="explicitly inspect a configured remote's exact tag refs")
    commands.add_parser("candidate", help="isolated independent consumer qualification (see candidate --help)")
    commands.add_parser("assert-tests", help="assert named live test evidence (see assert-tests --help)")
    args = parser.parse_args(argv)
    try:
        if args.command == "modules":
            role = "sdk" if args.release_only else args.role
            if args.release_only and args.role == "integration":
                raise ValueError("--release-only conflicts with --role integration")
            if args.version is not None:
                inventory.release_version(args.version)
            mods = inventory.validate(root, ref=args.ref)
            selected = {d: m for d, m in mods.items() if role is None or m["role"] == role}
            if args.format == "dirs" and not args.json:
                # Machine-readable output consumed by POSIX shell word splitting
                # (including Git Bash on Windows). Native text stdout inserts CR.
                lines = "".join(f"{d}\n" for d in selected)
                if hasattr(sys.stdout, "buffer"):
                    sys.stdout.flush()
                    sys.stdout.buffer.write(lines.encode("utf-8"))
                    sys.stdout.buffer.flush()
                else:
                    sys.stdout.write(lines)
            else:
                rows = [
                    {"dir": d, "path": m["path"], "floor": m["floor"], "role": m["role"],
                     "requires": m["requires"], "deps": [name for name in m["requires"] if inventory.internal(name)],
                     "tag": inventory.module_tag(d, args.version) if args.version and m["role"] == "sdk" else None}
                    for d, m in selected.items()
                ]
                print(json.dumps(rows, indent=2))
        elif args.command == "tag":
            print(json.dumps(inventory.parse_tag(inventory.records(root, ref=args.ref), args.name)))
        elif args.command == "check":
            target, version = args.target, args.version
            if args.tag:
                parsed = inventory.parse_tag(inventory.records(root, ref=args.ref), args.tag)
                if target or (version is not None and version != parsed["version"]):
                    raise ValueError("--tag determines the exact target and version")
                target, version = [parsed["dir"]], parsed["version"]
            mods = inventory.validate(root, targets=target, strict=args.strict or bool(args.tag),
                                      version=version, ref=args.ref)
            scope = target or [d for d, m in mods.items() if m["role"] == "sdk"]
            print("manifest ok:", ", ".join(inventory.topology(mods, scope)),
                  f"({len(mods)} modules; {'strict' if args.strict or args.tag else 'developer'} check)")
        elif args.command == "release-notes":
            print(release.notes(root, args.version, args.ref), end="")
        elif args.command == "release":
            print(json.dumps(release.plan(root, args.version, target=args.target, ref=args.ref, remote=args.remote),
                             indent=2))
        return 0
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
