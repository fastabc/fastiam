"""Construct isolated Go module archives from the current FastIAM candidate checkout.

Produces synthetic v0.2.0-testrelease.g<hash> archives for the root module and all
publishable submodules into a local file:// GOPROXY directory, rewriting internal
module requirements to the synthetic version and stripping all local replace
directives. Third-party dependencies are mirrored from the local Go module cache.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile


def escape_module_path(path: str) -> str:
    out = []
    for ch in path:
        if "A" <= ch <= "Z":
            out.append("!" + ch.lower())
        else:
            out.append(ch)
    return "".join(out)


def strip_replaces_and_rewrite_internal(mod_bytes: bytes, internal_modules: set[str], version: str) -> bytes:
    text = mod_bytes.decode("utf-8")
    # Remove single-line replace directives and block replace(...) directives.
    text = re.sub(r"(?m)^replace\s*\(\n(?:.*?\n)*?\)\s*\n?", "", text)
    text = re.sub(r"(?m)^replace\s+[^\n]+\n?", "", text)
    for mod in sorted(internal_modules, key=len, reverse=True):
        pattern = r"(?m)(^\s*" + re.escape(mod) + r"[\t ]+)v[^\s]+"
        text = re.sub(pattern, lambda m: m.group(1) + version, text)
    return text.encode("utf-8")


def main() -> None:
    repo = Path(sys.argv[1]).resolve()
    proxy = Path(sys.argv[2]).resolve()
    cache = Path(sys.argv[3]).resolve()

    entries = subprocess.check_output(
        ["git", "-C", str(repo), "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    ).decode("utf-8").split("\0")

    paths: list[tuple[str, bytes]] = []
    for name in sorted(set(entries)):
        if not name:
            continue
        p = repo / name
        if not p.exists():
            continue
        if p.is_symlink() or not p.is_file():
            raise SystemExit(f"unexpected non-regular candidate source: {name}")
        paths.append((name, p.read_bytes()))

    # Discover root + publishable submodules (excluding */internal/* test-only modules).
    module_prefixes: dict[str, str] = {}
    all_nested_prefixes: list[str] = []
    for name, data in paths:
        if name == "go.mod" or name.endswith("/go.mod"):
            m = re.search(r"(?m)^module\s+(\S+)", data.decode("utf-8"))
            if not m:
                raise SystemExit(f"missing module directive in {name}")
            mod_path = m.group(1)
            prefix = "" if name == "go.mod" else name[: -len("go.mod")]
            if prefix:
                all_nested_prefixes.append(prefix)
            if "/internal/" in ("/" + prefix):
                continue
            module_prefixes[mod_path] = prefix

    internal_modules = set(module_prefixes.keys())

    digest = hashlib.sha256()
    for name, data in paths:
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(data).digest())
    version = "v0.2.0-testrelease.g" + digest.hexdigest()[:16]

    commit_time = subprocess.check_output(
        ["git", "-C", str(repo), "show", "-s", "--format=%ct", "HEAD"], text=True
    ).strip()
    when = datetime.datetime.fromtimestamp(int(commit_time), datetime.timezone.utc).isoformat().replace("+00:00", "Z")

    for module, prefix in sorted(module_prefixes.items()):
        esc = escape_module_path(module)
        dst = proxy / esc / "@v"
        dst.mkdir(parents=True, exist_ok=True)
        items: dict[str, bytes] = {}
        for name, data in paths:
            if not name.startswith(prefix):
                continue
            rel = name[len(prefix):]
            if not rel:
                continue
            # Exclude files belonging to any nested Go module.
            excluded = False
            for other in all_nested_prefixes:
                if other != prefix and other.startswith(prefix) and name.startswith(other):
                    excluded = True
                    break
            if excluded:
                continue
            if any(part in (".git", "vendor") for part in Path(rel).parts):
                continue
            if rel == "go.mod":
                data = strip_replaces_and_rewrite_internal(data, internal_modules, version)
            items[rel] = data
        if prefix and "LICENSE" not in items:
            for name, data in paths:
                if name == "LICENSE":
                    items[name] = data
                    break
        if "go.mod" not in items:
            raise SystemExit(f"missing go.mod in {module}")
        (dst / f"{version}.mod").write_bytes(items["go.mod"])
        (dst / f"{version}.info").write_text(json.dumps({"Version": version, "Time": when}))
        (dst / "list").write_text(version + "\n")
        with zipfile.ZipFile(dst / f"{version}.zip", "w", zipfile.ZIP_DEFLATED) as archive:
            for rel, data in sorted(items.items()):
                info = zipfile.ZipInfo(f"{module}@{version}/{rel}", date_time=(2000, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                archive.writestr(info, data)

    # Mirror cached third-party modules from GOMODCACHE/cache/download into the local proxy.
    dl_root = cache / "cache" / "download"
    if dl_root.is_dir():
        for root, _dirs, files in os.walk(dl_root):
            rel_dir = Path(root).relative_to(dl_root)
            # Skip any pre-existing fastiam entries so synthetic archives are authoritative.
            if rel_dir.parts and rel_dir.parts[0] == "github.com" and len(rel_dir.parts) >= 3 and rel_dir.parts[1] == "fastabc" and rel_dir.parts[2] == "fastiam":
                continue
            if rel_dir.name != "@v":
                continue
            out_dir = proxy / rel_dir
            out_dir.mkdir(parents=True, exist_ok=True)
            versions = set()
            for fname in files:
                if fname.endswith((".mod", ".info", ".zip")):
                    shutil.copyfile(Path(root) / fname, out_dir / fname)
                    if fname.endswith(".info"):
                        versions.add(fname[:-5])
            if versions:
                (out_dir / "list").write_text("\n".join(sorted(versions)) + "\n")

    print(json.dumps({"version": version, "modules": sorted(internal_modules)}))


if __name__ == "__main__":
    main()
