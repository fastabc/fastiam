#!/bin/sh
# Verify module manifests across FastIAM root and all publishable submodules.
# Set RELEASE_CHECK=1 when validating a tagged/release-ready checkout (forbids
# local replace/exclude directives and v0.0.0 placeholders).
set -eu

GO="${GO:-go}"
cd "$(dirname "$0")/.."
export GOWORK=off

# Discover root and all publishable submodules (excluding internal test-only modules).
MODULES="."
for modfile in $(find . -mindepth 2 -maxdepth 4 -name go.mod | sed 's|^\./||' | sort); do
    dir="$(dirname "$modfile")"
    case "$dir" in
        */internal/*) continue ;;
    esac
    MODULES="$MODULES $dir"
done

for mod in $MODULES; do
    manifest="$("$GO" -C "$mod" mod edit -json)"
    printf '%s\n' "$manifest" | python3 -c '
import json, os, re, sys

m = json.load(sys.stdin)
mod = m["Module"]["Path"]
release_check = os.environ.get("RELEASE_CHECK") == "1"

go_ver = m.get("Go")
toolchain = m.get("Toolchain")
if go_ver != "1.25.0":
    raise SystemExit(f"{mod}: unexpected go baseline {go_ver!r} (want 1.25.0)")
if toolchain:
    raise SystemExit(f"{mod}: unexpected toolchain directive {toolchain!r}")

reqs = m.get("Require") or []
req_map = {r["Path"]: r["Version"] for r in reqs}

if mod == "github.com/fastabc/fastiam":
    if set(req_map.keys()) != {"github.com/fastabc/fastkit"}:
        raise SystemExit(f"{mod}: unexpected root requires: {sorted(req_map.keys())}")

if mod.endswith("/store/gorm"):
    for bad in (
        "github.com/glebarez/sqlite",
        "gorm.io/driver/sqlite",
        "gorm.io/driver/postgres",
        "gorm.io/driver/mysql",
        "github.com/mattn/go-sqlite3",
    ):
        if bad in req_map:
            raise SystemExit(f"{mod}: must not require concrete SQL driver: {bad}")

if mod.endswith("/pdp/grpcpdp") or mod.endswith("/pdp/grpc"):
    if "github.com/fastabc/fastiam/sdk/pdpclient" in req_map:
        raise SystemExit(f"{mod}: server module must not depend on sdk/pdpclient")

if release_check:
    if m.get("Replace"):
        raise SystemExit(f"{mod}: release manifest must not contain replace directives")
    if m.get("Exclude"):
        raise SystemExit(f"{mod}: release manifest must not contain exclude directives")
    for p, v in req_map.items():
        if not re.fullmatch(r"v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?", v) or v == "v0.0.0" or "-testrelease" in v:
            raise SystemExit(f"{mod}: placeholder/invalid version {v!r} for {p}")

print("manifest ok:", mod)
'
done
