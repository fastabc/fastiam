"""Independent FastIAM SDK consumers from an isolated source candidate or a real tag.

Candidate archives contain only the selected module's SDK dependency closure.
The proxy is file-only, based on tracked checksums and already cached real
dependencies. No publish, source writeback, external fallback or test-only
module archive is possible.
"""
import argparse
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import difflib
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile

import inventory

BASE = "github.com/fastabc/fastiam"
FIXTURES = {
    ".": "root_test.go",
    "api/gen/authzv1": "proto_test.go",
    "coord/redis": "redis_test.go",
    "hasher/argon2": "argon2_test.go",
    "store/gorm": "gorm_test.go",
    "sdk/pdpclient": "pdpclient_test.go",
    "pdp/grpcpdp": "grpcpdp_test.go",
}
VERSION = re.compile(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?")


def run(*args, cwd=None, env=None, capture=False):
    return subprocess.run(args, cwd=cwd, env=env, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def go_path(go=None):
    binary = shutil.which(str(go or os.getenv("GO") or "go"))
    if not binary:
        raise ValueError("Go executable unavailable")
    return str(Path(binary).resolve())


def release_version(value, *, published=False):
    m = VERSION.fullmatch(value)
    if not m or any(re.fullmatch(r"0[0-9]+", part) for part in (m[1] or "").split(".")):
        raise ValueError("invalid SDK version: " + value)
    if published and (value == "v0.0.0" or "-testrelease" in value):
        raise ValueError("synthetic version cannot be verified as published")
    return value


def sum_records(text):
    output = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) != 3 or not re.fullmatch(r"h1:[A-Za-z0-9+/]{43}=", fields[2]):
            raise ValueError("malformed tracked Go checksum")
        key = tuple(fields[:2])
        dependency_path(*key)
        if key in output and output[key] != fields[2]:
            raise ValueError("conflicting tracked Go checksum: " + " ".join(key))
        output[key] = fields[2]
    return output


def dependency_path(path, version):
    version = version.removesuffix("/go.mod")
    if not re.fullmatch(r"[A-Za-z0-9._~/-]+", path) or any(x in ("", ".", "..") for x in path.split("/")):
        raise ValueError("unsafe module identity")
    if not re.fullmatch(r"v[0-9][A-Za-z0-9.+-]*", version):
        raise ValueError("unsafe dependency version")
    return path, version


def sum_text(records):
    return "".join(f"{p} {v} {h}\n" for (p,v), h in sorted(records.items()))


def synthetic(key, modules, version):
    return key[0] in modules and key[1] in (version, version + "/go.mod")


def verified_sums(path, trusted, modules, version):
    records = sum_records(path.read_text(encoding="utf-8") if path.exists() else "")
    for key, digest in records.items():
        if not synthetic(key, modules, version) and trusted.get(key) != digest:
            raise ValueError("untrusted real checksum: " + " ".join(key))
    return {k:v for k,v in records.items() if not synthetic(k, modules, version)}


def safe_relative(name):
    p = PurePosixPath(name)
    if p.is_absolute() or any(x in ("..", ".git") for x in p.parts) or "\\" in name:
        raise ValueError("unsafe candidate path: " + name)
    return p.as_posix()


def snapshot(root, dest, ref):
    """Freeze committed source; working copy is opt-in for development."""
    if ref:
        sha = inventory.resolve_ref(root,ref)
        data = subprocess.check_output(["git", "-C", str(root), "archive", "--format=tar", sha])
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for item in archive:
                name = safe_relative(item.name)
                if item.isdir():
                    continue
                if not item.isfile():
                    raise ValueError("nonregular candidate source: " + name)
                target = dest / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(item) as src:
                    target.write_bytes(src.read())
        return sha
    names = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z", "--cached",
                                     "--others", "--exclude-standard"]).decode().split("\0")
    for name in sorted(set(names)):
        if not name:
            continue
        safe_relative(name)
        src = root / name
        if not src.exists() and not src.is_symlink():
            continue
        if src.is_symlink() or not src.is_file() or src.resolve() != root / name:
            raise ValueError("nonregular candidate source: " + name)
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
    return "worktree@" + inventory.resolve_ref(root,"HEAD")


def closure(records, target):
    if target not in records or records[target]["role"] != "sdk":
        raise ValueError("target is not a published SDK module: " + target)
    if target not in FIXTURES:
        raise ValueError("missing independent consumer fixture: " + target)
    dirs = inventory.topology(records, (target,))
    if any(records[d]["role"] != "sdk" for d in dirs):
        raise ValueError("SDK closure includes a test-only module")
    return dirs


def escape(s):
    return "".join("!" + x.lower() if "A" <= x <= "Z" else x for x in s)


def align(source, dirs, records, version, go, env):
    paths = {records[d]["path"] for d in dirs}
    trusted, originals = {}, {}
    for d in dirs:
        rec = records[d]
        if rec["manifest"].get("Toolchain") or rec["manifest"].get("Exclude"):
            raise ValueError("unexpected source manifest overrides: " + d)
        edits = [f"-require={p}@{version}" for p in rec["requires"] if p in paths]
        # inventory validation has already checked relative replacement
        # targets. Only remove replacements in the selected SDK closure.
        for r in rec["manifest"].get("Replace") or []:
            if r["Old"]["Path"] not in paths:
                raise ValueError("candidate replacement outside selected closure")
            edits.append("-dropreplace=" + r["Old"]["Path"])
        mod = source / d / "go.mod"
        if edits:
            run(go, "mod", "edit", *edits, str(mod), env=env)
        sums = source / d / "go.sum"
        current = sum_records(sums.read_text(encoding="utf-8") if sums.exists() else "")
        real = {k:v for k,v in current.items() if not synthetic(k, paths, version)}
        for k,v in real.items():
            if k in trusted and trusted[k] != v:
                raise ValueError("conflicting real checksum: " + " ".join(k))
            trusted[k] = v
        originals[d] = (mod.read_text(encoding="utf-8"), real)
        if sums.exists():
            sums.write_text(sum_text(real), encoding="utf-8")
    return paths, trusted, originals


def archive(source, proxy, dirs, records, version, when):
    all_nested = [d + "/" for d in records if d != "."]
    for d in dirs:
        rec = records[d]
        module = rec["path"]
        prefix = "" if d == "." else d + "/"
        items, casefolded = {}, set()
        for f in sorted((source / d).rglob("*")):
            if not f.is_file():
                continue
            name = f.relative_to(source).as_posix()
            if any(n != prefix and n.startswith(prefix) and name.startswith(n) for n in all_nested):
                continue
            rel = name[len(prefix):]
            if "vendor" in PurePosixPath(rel).parts:
                continue
            if rel.casefold() in casefolded:
                raise ValueError("case-folded module archive path collision: " + rel)
            casefolded.add(rel.casefold())
            items[rel] = f.read_bytes()
        if "go.mod" not in items:
            raise ValueError("missing candidate manifest")
        if prefix and "LICENSE" not in items:
            items["LICENSE"] = (source / "LICENSE").read_bytes()
        dst = proxy / escape(module) / "@v"
        dst.mkdir(parents=True)
        (dst / (version + ".mod")).write_bytes(items["go.mod"])
        (dst / (version + ".info")).write_text(json.dumps({"Version":version,"Time":when}), encoding="utf-8")
        with zipfile.ZipFile(dst / (version + ".zip"), "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in sorted(items.items()):
                info = zipfile.ZipInfo(f"{module}@{version}/{name}", date_time=(2000,1,1,0,0,0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                z.writestr(info, data)


def go_mod_hash(data):
    line = hashlib.sha256(data).hexdigest() + "  go.mod\n"
    return "h1:" + base64.b64encode(hashlib.sha256(line.encode("ascii")).digest()).decode("ascii")


def cache_copy(cache, proxy, module, version, trusted):
    dependency_path(module, version)
    src = cache / "cache/download" / escape(module) / "@v"
    dst = proxy / escape(module) / "@v"
    for ext in (".info",".mod",".zip"):
        path = src / (escape(version) + ext)
        if not path.is_file():
            continue
        if ext == ".zip" and (module,version) not in trusted:
            continue
        if ext == ".mod":
            expected = trusted.get((module,version+"/go.mod"))
            if expected is None:
                continue
            if go_mod_hash(path.read_bytes()) != expected:
                raise ValueError("cached manifest checksum mismatch: " + module)
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dst / path.name)


def fetch_external(go, warm, cache, proxy, trusted, versions, env, *, archives):
    """Normal Go retrieval of already known identities, never a target archive."""
    command=["mod","download","-json"] if archives else ["list","-e","-m","-json"]
    for start in range(0,len(versions),32):
        batch=versions[start:start+32]
        result=subprocess.run([go,*command,*(f"{p}@{v}" for p,v in batch)],cwd=warm,env=env,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        for record in graph_records(result.stdout):
            dep,ver=record.get("Path"),record.get("Version")
            if (dep,ver) not in batch:
                raise ValueError("unexpected external version metadata")
            for field,suffix in (("Sum",""),("GoModSum","/go.mod")):
                expected=trusted.get((dep,ver+suffix))
                if expected and record.get(field) not in (None,"",expected):
                    raise ValueError("external checksum mismatch: "+dep)
            error=record.get("Error")
            if isinstance(error,dict):
                error=error.get("Err","")
            if error and "checksum mismatch" in str(error).lower():
                raise ValueError("external checksum mismatch: "+dep)
        if result.returncode and "checksum mismatch" in result.stderr.lower():
            raise ValueError("external checksum verification failed")
        # Historical unused metadata may no longer be downloadable. Do not
        # fill it with an unchecked archive; a required miss fails locally.
        for dep,ver in batch:
            cache_copy(cache,proxy,dep,ver,trusted)


def seed_proxy(cache, proxy, trusted, paths, version, go, env, *, normal=None):
    """Copy only authentic cache files scoped to the selected ledger.

    On a cold cache, normal Go can fetch explicitly checksummed ZIPs or
    tiny metadata-only versions. The candidate itself stays file-only.
    """
    versions={(p,v.removesuffix("/go.mod")) for p,v in trusted}
    zip_missing,meta_missing=[],[]
    for mod,ver in sorted(versions):
        if mod in paths and ver==version:
            continue
        cache_copy(cache,proxy,mod,ver,trusted)
        dst=proxy/escape(mod)/"@v"
        if (mod,ver) in trusted and not (dst/(escape(ver)+".zip")).is_file():
            zip_missing.append((mod,ver))
        elif not (dst/(escape(ver)+".info")).is_file() or ((mod,ver+"/go.mod") in trusted and not (dst/(escape(ver)+".mod")).is_file()):
            meta_missing.append((mod,ver))

    online = normal is not None and run(go,"env","GOPROXY",env=normal,capture=True).strip()!="off"
    warm=proxy.parent/"external-prewarm"
    if online:
        if run(go,"env","GOSUMDB",env=normal,capture=True).strip()=="off":
            raise ValueError("external cache prewarm requires normal checksum verification")
        warm.mkdir()
        (warm/"go.mod").write_text("module example.test/fastiam-prewarm\n\ngo 1.25.0\n",encoding="utf-8")
        (warm/"go.sum").write_text(sum_text(trusted),encoding="utf-8")
        fetch_external(go,warm,cache,proxy,trusted,zip_missing,normal,archives=True)
        fetch_external(go,warm,cache,proxy,trusted,meta_missing,normal,archives=False)

    graph=set()
    for mod,ver in sorted(versions):
        path=proxy/escape(mod)/"@v"/(escape(ver)+".mod")
        if path.is_file():
            doc=json.loads(run(go,"mod","edit","-json",str(path),env=env,capture=True))
            graph.update((r["Path"],r["Version"]) for r in doc.get("Require") or [])
    graph_missing=[]
    for mod,ver in sorted(graph-versions):
        if mod in paths and ver==version:
            continue
        cache_copy(cache,proxy,mod,ver,trusted)
        if mod!=BASE and not mod.startswith(BASE+"/") and not (proxy/escape(mod)/"@v"/(escape(ver)+".info")).is_file():
            graph_missing.append((mod,ver))
    if online:
        fetch_external(go,warm,cache,proxy,trusted,graph_missing,normal,archives=False)


def graph_records(raw):
    decoder = json.JSONDecoder()
    raw = raw.strip()
    while raw:
        record,end = decoder.raw_decode(raw)
        raw = raw[end:].lstrip()
        yield record


def assert_consumer_graph(target, modules, graph, manifest, version, records):
    expected = {records[d]["path"] for d in modules}
    actual = set()
    for record in graph:
        path = record["Path"]
        if record.get("Replace"):
            raise ValueError("consumer has a dependency replacement")
        if path == BASE or path.startswith(BASE+"/"):
            actual.add(path)
            if record.get("Version") != version:
                raise ValueError("consumer selected unexpected SDK version: " + path)
    if actual != expected:
        raise ValueError("consumer SDK graph mismatch: " + str(sorted(actual ^ expected)))
    if manifest.get("Replace") or manifest.get("Exclude") or manifest.get("Toolchain"):
        raise ValueError("consumer has unexpected overrides")
    direct = {r["Path"] for r in manifest.get("Require") or [] if not r.get("Indirect")}
    if direct != {records[target]["path"]}:
        raise ValueError("consumer must directly require exactly one SDK: " + str(sorted(direct)))
    graph_paths={r["Path"] for r in graph}
    if target == "." and graph_paths != {"example.test/fastiam-consumer",BASE,"github.com/fastabc/fastkit"}:
        raise ValueError("root consumer dependency boundary changed")


def assert_import_boundary(target, imports):
    # Upstream gorm.io/gorm declares sqlite3 in its own module graph for
    # its tests. The FastIAM SDK boundary is the actual consumer dependency
    # closure: metadata in go list -m all is not a linked driver.
    if target == "store/gorm" and any(p.startswith(("gorm.io/driver/","github.com/mattn/go-sqlite3",
                                                    "github.com/glebarez/","modernc.org/sqlite")) for p in imports):
        raise ValueError("GORM consumer imports a concrete database driver")


@contextmanager
def scratch():
    temp = Path(tempfile.mkdtemp(prefix="fastiam-consumer-")).resolve()
    try:
        yield temp
    finally:
        for root, dirs, files in os.walk(temp, topdown=True):
            for name in [root]+[os.path.join(root,p) for p in dirs+files]:
                if not os.path.islink(name):
                    try:
                        os.chmod(name,os.stat(name).st_mode|stat.S_IWUSR)
                    except FileNotFoundError:
                        pass
        shutil.rmtree(temp)


def tidy_check(source, target, original, trusted, paths, version, go, env):
    module = source / target
    # The closure's authentic real sums seed the temporary mod graph.
    (module / "go.sum").write_text(sum_text(trusted), encoding="utf-8")
    run(go,"mod","tidy",cwd=module,env=env)
    own_mod, own_sums = original
    actual = (module/"go.mod").read_text(encoding="utf-8")
    current = verified_sums(module/"go.sum",trusted,paths,version)
    if actual != own_mod:
        print("".join(difflib.unified_diff(own_mod.splitlines(keepends=True),actual.splitlines(keepends=True),
                                         fromfile=target+"/go.mod",tofile=target+"/go.mod (candidate tidy)")),end="")
        raise ValueError("module manifest tidy drift: " + target)
    # Existing historical checksums are not removed from a release merely
    # because Go did not need them. Missing real required sums do fail.
    if any(own_sums.get(k)!=v for k,v in current.items()):
        raise ValueError("module checksum tidy drift: " + target)


def consumer(root, temp, target, dirs, records, version, go, env, trusted=None, *, fixture_bytes=None):
    directory = temp / "consumer"
    directory.mkdir()
    if fixture_bytes is None:
        fixture = root / "tools/testdata" / FIXTURES[target]
        if not fixture.is_file() or fixture.is_symlink():
            raise ValueError("missing independent consumer fixture: " + target)
        shutil.copyfile(fixture, directory/"consumer_test.go")
    else:
        (directory/"consumer_test.go").write_bytes(fixture_bytes)
    run(go,"mod","init","example.test/fastiam-consumer",cwd=directory,env=env)
    record = records[target]
    run(go,"mod","edit","-go="+record["floor"],f'-require={record["path"]}@{version}',cwd=directory,env=env)
    if trusted is not None:
        (directory/"go.sum").write_text(sum_text(trusted), encoding="utf-8")
    run(go,"mod","tidy","-go="+record["floor"],cwd=directory,env=env)
    run(go,"mod","verify",cwd=directory,env=env)
    manifest=json.loads(run(go,"mod","edit","-json",cwd=directory,env=env,capture=True))
    graph = list(graph_records(run(go,"list","-mod=readonly","-m","-json","all",cwd=directory,env=env,capture=True)))
    assert_consumer_graph(target, dirs, graph, manifest, version, records)
    imports=run(go,"list","-mod=readonly","-deps","-test","-f","{{if not .Standard}}{{.ImportPath}}{{end}}",".",
                cwd=directory,env=env,capture=True).splitlines()
    assert_import_boundary(target,imports)
    if trusted is not None:
        verified_sums(directory/"go.sum",trusted,{records[d]["path"] for d in dirs},version)
    run(go,"test","-mod=readonly","-race","-count=1",".",cwd=directory,env=env)
    print(f"{target}: independent consumer verified {version} ({len(graph)} graph modules)", flush=True)


def candidate(root, target, version, *, ref="HEAD", go=None):
    root=Path(root).resolve()
    go=go_path(go)
    version=release_version(version)
    if ref:
        ref=inventory.resolve_ref(root,ref)
    records=inventory.validate(root, targets=(target,), go=go, ref=ref)
    dirs=closure(records,target)
    normal=dict(os.environ,GOWORK="off",GOTOOLCHAIN="local")
    normal.pop("GOFLAGS",None)
    cache=Path(run(go,"env","GOMODCACHE",env=normal,capture=True).strip())
    with scratch() as temp:
        source=temp/"source"
        source.mkdir()
        sha=snapshot(root,source,ref)
        offline=dict(normal,GOPROXY="off")
        paths,trusted,originals=align(source,dirs,records,version,go,offline)
        for item in dirs:
            for dep, ver in records[item]["requires"].items():
                if dep not in paths and (dep,ver+"/go.mod") not in trusted:
                    raise ValueError("missing tracked dependency checksum: "+dep+" "+ver)
        epoch=int(run("git","-C",str(root),"show","-s","--format=%ct",ref or "HEAD",capture=True).strip())
        when=datetime.fromtimestamp(epoch,timezone.utc).isoformat().replace("+00:00","Z")
        proxy=temp/"proxy"
        archive(source,proxy,dirs,records,version,when)
        seed_proxy(cache,proxy,trusted,paths,version,go,offline,normal=normal)
        env=dict(normal,GOPROXY=proxy.as_uri(),GONOPROXY="none",GOPRIVATE="",
                 GONOSUMDB=",".join(sorted(paths)),GOSUMDB="sum.golang.org http://127.0.0.1:0",
                 GOMODCACHE=str(temp/"tidy-cache"))
        print(f"candidate {target} @ {sha}: local file proxy, {len(dirs)} SDK archives",flush=True)
        tidy_check(source,target,originals[target],trusted,paths,version,go,env)
        # Consumer cache is fresh, not the temporary module's tidy cache.
        env["GOMODCACHE"]=str(temp/"consumer-cache")
        consumer(root,temp,target,dirs,records,version,go,env,trusted)


def published_fixture(root, target, commit):
    """Use the regular test fixture committed with the exact SDK tag, not HEAD."""
    name = "tools/testdata/" + FIXTURES[target]
    entry = inventory.git(root, "ls-tree", "-z", commit, "--", name)
    header, _, path = entry.partition(b"\t")
    fields = header.split()
    if (len(fields) != 3 or fields[0] not in (b"100644", b"100755")
            or fields[1] != b"blob" or path != name.encode("utf-8") + b"\0"):
        raise ValueError("missing regular tagged consumer fixture: " + target)
    return inventory.git(root, "show", f"{commit}:{name}")


def assert_published_checksums(result, path, version):
    if (result.get("Path") != path or result.get("Version") != version or result.get("Error")
            or any(not re.fullmatch(r"h1:[A-Za-z0-9+/]{43}=", str(result.get(key, "")))
                   for key in ("Sum", "GoModSum"))):
        raise ValueError("published source origin or checksum mismatch: " + path)


def assert_published_origin(result, path, version, expected_commit, *, proxy_result=None):
    """Fresh direct source must identify the exact tag and match public proxy sums."""
    assert_published_checksums(result, path, version)
    if (result.get("Origin") or {}).get("Hash") != expected_commit:
        raise ValueError("published source origin or checksum mismatch: " + path)
    if proxy_result is not None:
        assert_published_checksums(proxy_result, path, version)
        if any(result[key] != proxy_result[key] for key in ("Sum", "GoModSum")):
            raise ValueError("published proxy/direct checksum mismatch: " + path)


def published(root,target,version,*,ref=None,go=None):
    root=Path(root).resolve()
    go=go_path(go)
    version=release_version(version,published=True)
    tag=version if target=="." else target+"/"+version
    tag_commit=inventory.resolve_ref(root,"refs/tags/"+tag)
    sha=inventory.resolve_ref(root,ref) if ref else tag_commit
    if sha!=tag_commit:
        raise ValueError("published validation ref differs from local source tag: "+tag)
    records=inventory.validate(root,targets=(target,),strict=True,version=version,go=go,ref=sha)
    dirs=closure(records,target)
    fixture=published_fixture(root,target,sha)
    # Verify actual public availability with the public proxy and checksum DB.
    # Do not inherit private patterns, insecure overrides, or persistent GOENV.
    env=dict(os.environ,GOWORK="off",GOTOOLCHAIN="local",GOENV="off",GO111MODULE="on",
             GOPROXY="https://proxy.golang.org",GOPRIVATE="",GONOPROXY="none",
             GONOSUMDB="none",GOINSECURE="none",GOSUMDB="sum.golang.org")
    env.pop("GOFLAGS",None)
    with scratch() as temp:
        env["GOMODCACHE"]=str(temp/"public-cache")
        print(f"published {target} @ {sha}: fresh public Go consumer",flush=True)
        consumer(root,temp,target,dirs,records,version,go,env,fixture_bytes=fixture)
        # Only the same-repository exact versions require direct VCS provenance.
        # An empty directory and independent module cache keep direct downloads
        # from resolving the consumer's external dependency graph a second time.
        provenance=temp/"provenance"
        provenance.mkdir()
        direct=dict(env,GOPROXY="direct",GOMODCACHE=str(temp/"direct-cache"))
        for d in dirs:
            dependency_tag=version if d=="." else d+"/"+version
            expected=inventory.resolve_ref(root,"refs/tags/"+dependency_tag)
            path=records[d]["path"]
            proxy_info=json.loads(run(go,"mod","download","-json",f"{path}@{version}",
                                      cwd=temp/"consumer",env=env,capture=True))
            info=json.loads(run(go,"mod","download","-json",f"{path}@{version}",
                                cwd=provenance,env=direct,capture=True))
            assert_published_origin(info,path,version,expected,proxy_result=proxy_info)
            print(f"{path}@{version}: verified origin {expected} and public checksums",flush=True)


def main(argv, root):
    p=argparse.ArgumentParser(prog="iam.py candidate",allow_abbrev=False)
    p.add_argument("--target",default="all")
    p.add_argument("--version",default="v0.2.0-testrelease")
    p.add_argument("--published",action="store_true")
    refs=p.add_mutually_exclusive_group()
    refs.add_argument("--ref")
    refs.add_argument("--worktree",action="store_true")
    args=p.parse_args(argv)
    if args.published and args.worktree:
        p.error("published verification requires committed source")
    version=release_version(args.version,published=args.published)
    root=Path(root).resolve()
    go=go_path()
    if args.published:
        # The root version tag defines the release inventory, even if master
        # has since changed its module layout. Each lane uses its own exact tag.
        if args.target == "all":
            tag_ref=inventory.resolve_ref(root,"refs/tags/"+version)
            records=inventory.records(root,go=go,ref=tag_ref)
            targets=[d for d in inventory.topology(records) if records[d]["role"]=="sdk"]
        else:
            targets=[args.target]
        for target in targets:
            published(root,target,version,ref=args.ref,go=go)
        return
    ref=None if args.worktree else inventory.resolve_ref(root,args.ref or "HEAD")
    records=inventory.records(root,go=go,ref=ref)
    targets=[d for d in inventory.topology(records) if records[d]["role"]=="sdk"] if args.target=="all" else [args.target]
    for target in targets:
        closure(records,target)
        candidate(root,target,version,ref=ref,go=go)
