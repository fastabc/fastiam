"""Read FastIAM's actual Git-managed Go manifests without resolving modules."""

from contextlib import nullcontext
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import subprocess
from tempfile import TemporaryDirectory

BASE = "github.com/fastabc/fastiam"
FASTKIT = "github.com/fastabc/fastkit"
GEN = "api/gen/authzv1"
CLIENT = "sdk/pdpclient"
SERVER = "pdp/grpcpdp"
GORM = "store/gorm"
SQL_DRIVERS = frozenset((
    "github.com/glebarez/sqlite", "github.com/glebarez/go-sqlite",
    "gorm.io/driver/sqlite", "gorm.io/driver/postgres", "gorm.io/driver/mysql",
    "github.com/mattn/go-sqlite3", "modernc.org/sqlite",
    "github.com/go-sql-driver/mysql", "github.com/jackc/pgx/v5", "github.com/lib/pq",
))
_GO = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))?")
_SEMVER = re.compile(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
                     r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")


def valid_pin(value):
    if not isinstance(value, str) or not _SEMVER.fullmatch(value):
        return False
    if value == "v0.0.0" or "-testrelease" in value:
        return False
    prerelease = value.split("+", 1)[0].partition("-")[2]
    return not any(len(p) > 1 and p.isdigit() and p.startswith("0") for p in prerelease.split("."))


def release_version(value):
    if not valid_pin(value) or "+" in value:
        raise ValueError(f"invalid release version: {value!r}")
    return value


def go_version(value):
    if not isinstance(value, str) or not _GO.fullmatch(value):
        raise ValueError(f"invalid Go floor: {value!r}")
    return tuple(([int(x) for x in value.split(".")] + [0])[:3])


def git(root, *args):
    try:
        return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"Git {args[0]} failed") from exc


def resolve_ref(root, ref):
    return git(root, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()


def _directory(name):
    path = PurePosixPath(name)
    if path.is_absolute() or path.as_posix() != name or any(
        part == ".." or not re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in path.parts
    ):
        raise ValueError(f"invalid module manifest path: {name!r}")
    return path.parent.as_posix()


def discover(root, ref=None):
    """Return dirs, using one frozen Git commit or the tracked/unignored worktree."""
    root = Path(root).resolve()
    if ref is not None:
        sha = resolve_ref(root, ref)
        # Include mode so a committed symlink cannot be parsed as a manifest.
        entries = git(root, "ls-tree", "-r", "-z", sha).decode().split("\0")
        paths = {}
        for entry in filter(None, entries):
            info, name = entry.split("\t", 1)
            if PurePosixPath(name).name == "go.mod":
                if info.split()[0] not in ("100644", "100755"):
                    raise ValueError(f"non-regular committed manifest: {name}")
                paths[name] = _directory(name)
    else:
        names = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard",
                    "--", "go.mod", "**/go.mod").decode().split("\0")
        paths = {}
        for name in set(filter(None, names)):
            if PurePosixPath(name).name != "go.mod":
                continue
            directory = _directory(name)
            path = root / name
            if path.is_symlink() or (path.exists() and path.resolve() != path):
                raise ValueError(f"symlinked manifest: {name}")
            if path.is_file():
                paths[name] = directory
    dirs = sorted(paths.values())
    if "." not in dirs:
        raise ValueError("missing root go.mod")
    return dirs


def _manifest(path, go=None):
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off",
               GOFLAGS="", GO111MODULE="on")
    try:
        doc = json.loads(subprocess.check_output(
            [go or os.environ.get("GO", "go"), "mod", "edit", "-json", str(path)],
            env=env, cwd=path.parent, stderr=subprocess.PIPE))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"cannot parse manifest offline: {path.name}") from exc
    return doc


def records(root, go=None, ref=None):
    """Directory-keyed role, module path, Go floor, requires and raw manifest."""
    root = Path(root).resolve()
    sha = resolve_ref(root, ref) if ref is not None else None
    result = {}
    dirs = discover(root, sha)
    with TemporaryDirectory(prefix="fastiam-manifest-") if sha else nullcontext() as scratch:
        for directory in dirs:
            name = (PurePosixPath(directory) / "go.mod").as_posix()
            path = root / name
            if sha:
                path = Path(scratch) / "go.mod"
                path.write_bytes(git(root, "show", f"{sha}:{name}"))
            try:
                raw = _manifest(path, go)
                floor = raw.get("Go")
                go_version(floor)
                module = BASE if directory == "." else f"{BASE}/{directory}"
                if (raw.get("Module") or {}).get("Path") != module:
                    raise ValueError(f"module path mismatch (expected {module})")
                reqs = {}
                for req in raw.get("Require") or []:
                    if req["Path"] in reqs:
                        raise ValueError(f"duplicate requirement {req['Path']}")
                    reqs[req["Path"]] = req["Version"]
            except ValueError as exc:
                raise ValueError(f"{directory}: {exc}") from exc
            result[directory] = {
                "path": module, "floor": floor,
                "role": "integration" if "internal" in PurePosixPath(directory).parts else "sdk",
                "requires": reqs, "manifest": raw,
            }
    return result


def internal(path):
    return path == BASE or path.startswith(BASE + "/")


def topology(modules, targets=()):
    by_path = {mod["path"]: d for d, mod in modules.items()}
    visiting, done, order = [], set(), []

    def visit(d):
        if d not in modules:
            raise ValueError(f"unknown module directory: {d}")
        if d in visiting:
            raise ValueError(f"module dependency cycle: {' -> '.join(visiting + [d])}")
        if d in done:
            return
        visiting.append(d)
        deps = []
        for name in modules[d]["requires"]:
            if not internal(name):
                continue
            dep = by_path.get(name)
            if dep is None:
                raise ValueError(f"{d}: unknown same-repo requirement {name}")
            if modules[d]["role"] == "sdk" and modules[dep]["role"] != "sdk":
                raise ValueError(f"{d}: SDK requires integration module {name}")
            deps.append(dep)
        for dep in sorted(deps):
            visit(dep)
        visiting.pop()
        done.add(d)
        order.append(d)

    for directory in sorted(set(targets or modules)):
        visit(directory)
    return order


def _replacement_targets(modules):
    by_path = {m["path"]: d for d, m in modules.items()}
    replaced = {}
    for directory, mod in modules.items():
        raw = mod["manifest"]
        if raw.get("Toolchain") or raw.get("Exclude"):
            raise ValueError(f"{directory}: toolchain/exclude override not permitted")
        local = set()
        for rep in raw.get("Replace") or []:
            old, new = rep["Old"], rep["New"]
            path, value = old["Path"], new["Path"]
            target = by_path.get(path)
            # Check relative location lexically; a ref must be validated
            # independently of the checkout's actual paths or symlinks.
            resolved = posixpath.normpath(posixpath.join(directory, value))
            if (target is None or path in local or old.get("Version") or new.get("Version")
                    or not (value in (".", "..") or value.startswith(("./", "../")))
                    or resolved != target or modules[target]["role"] != "sdk"):
                raise ValueError(f"{directory}: invalid local replacement for {path}")
            local.add(path)
        replaced[directory] = local
        for name, pin in mod["requires"].items():
            if internal(name) and pin == "v0.0.0" and name not in local:
                raise ValueError(f"{directory}: placeholder for {name} needs its exact local replacement")
    return replaced


def validate(root, targets=(), strict=False, version=None, go=None, ref=None):
    """Validate the whole development graph, then only the requested strict closure."""
    return validate_records(records(root, go=go, ref=ref), targets, strict, version)


def validate_records(modules, targets=(), strict=False, version=None):
    topology(modules)
    root_req = modules["."]["requires"]
    if set(root_req) != {FASTKIT} or not valid_pin(root_req[FASTKIT]):
        raise ValueError("root must require only a real FastKit version")
    for d, mod in modules.items():
        if FASTKIT in mod["requires"] and mod["requires"][FASTKIT] != root_req[FASTKIT]:
            raise ValueError(f"{d}: FastKit pin differs from root")
        for path in mod["requires"]:
            if internal(path):
                dep = "." if path == BASE else path.removeprefix(BASE + "/")
                if go_version(mod["floor"]) < go_version(modules[dep]["floor"]):
                    raise ValueError(f"{d}: Go floor below dependency {dep}")
        if d == GORM and SQL_DRIVERS.intersection(mod["requires"]):
            raise ValueError(f"{d}: concrete SQL driver requirement {sorted(SQL_DRIVERS.intersection(mod['requires']))}")
    if GEN in modules and len(topology(modules, [GEN])) != 1:
        raise ValueError(f"{GEN}: generated API must not depend on another same-repo module")
    if CLIENT in modules and set(topology(modules, [CLIENT])) != {GEN, CLIENT}:
        raise ValueError(f"{CLIENT}: client must depend only on generated wire module (not root/server)")
    if SERVER in modules and CLIENT in topology(modules, [SERVER]):
        raise ValueError(f"{SERVER}: server must not depend on PDP client")
    replaced = _replacement_targets(modules)
    if version is not None:
        release_version(version)
    selected = tuple(targets) or tuple(d for d, m in modules.items() if m["role"] == "sdk")
    if not all(d in modules for d in selected):
        raise ValueError("unknown module directory in selected targets")
    if strict and any(modules[d]["role"] != "sdk" for d in selected):
        raise ValueError("integration module cannot be a release target")
    for d in topology(modules, selected):
        if not strict:
            continue
        mod = modules[d]
        if replaced[d]:
            raise ValueError(f"{d}: release manifest retains local replace")
        for name, pin in mod["requires"].items():
            if not valid_pin(pin):
                raise ValueError(f"{d}: placeholder/invalid version {pin!r} for {name}")
            if version is not None and internal(name) and pin != version:
                raise ValueError(f"{d}: {name} pins {pin}, expected {version}")
    return modules


def module_tag(directory, version):
    release_version(version)
    return version if directory == "." else f"{directory}/{version}"


def parse_tag(modules, name):
    directory, sep, version = name.rpartition("/")
    directory = directory if sep else "."
    release_version(version)
    if directory not in modules or modules[directory]["role"] != "sdk" or name != module_tag(directory, version):
        raise ValueError(f"unknown or test-only module tag: {name!r}")
    return {"dir": directory, "version": version, "tag": name}
