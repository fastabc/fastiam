"""Assert that named Go test suites actually ran and passed, not just the command."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


def assert_tests(lines, expected):
    if not expected or len(expected) != len(set(expected)):
        raise ValueError("expected test names must be nonempty and unique")
    events = {}
    packages = {}
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"invalid go test JSON at line {number}") from exc
        if not isinstance(item, dict):
            raise ValueError(f"invalid go test event at line {number}")
        action, package, name = item.get("Action"), item.get("Package"), item.get("Test")
        if action in ("fail", "build-fail"):
            raise ValueError("go test reported failure" + (f": {name}" if isinstance(name, str) else ""))
        if not isinstance(package, str) or not package:
            continue  # build output is not itself a passing test
        if isinstance(name, str) and name:
            events.setdefault((package, name), []).append(action)
        elif action in ("pass", "fail", "skip"):
            packages.setdefault(package, []).append(action)
    verified = []
    for name in expected:
        matches = [(pkg, actions) for (pkg, test), actions in events.items() if test == name]
        if len(matches) != 1:
            raise ValueError(f"required test missing or ambiguous: {name}")
        pkg, actions = matches[0]
        if actions.count("run") != 1 or actions.count("pass") != 1 or "skip" in actions:
            raise ValueError(f"required test did not run and pass exactly once: {name}")
        if packages.get(pkg, []).count("pass") != 1 or "skip" in packages.get(pkg, []):
            raise ValueError(f"required test package did not pass: {name}")
        # A required suite must not hide a skip/failure in a child test.
        for (child_pkg, child), child_actions in events.items():
            if child_pkg == pkg and child.startswith(name + "/") and (
                "skip" in child_actions or child_actions.count("run") != 1 or child_actions.count("pass") != 1
            ):
                raise ValueError(f"required suite has unverified subtest: {child}")
        verified.append(name)
    return verified


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("tests", nargs="+")
    args = parser.parse_args(argv)
    try:
        with args.log.open(encoding="utf-8") as stream:
            verified = assert_tests(stream, args.tests)
    except (OSError, ValueError) as exc:
        print(f"test evidence: {exc}", file=sys.stderr)
        return 1
    print("Required tests ran and passed: " + ", ".join(verified))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
