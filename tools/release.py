"""Read-only release planning and exact SDK version-note extraction.

This tool never creates or modifies tags, commits, remotes or GitHub Releases.
Local/bare-remote inspection is explicit; missing network evidence is not
treated as an empty remote.
"""

import re
import subprocess
from pathlib import Path

import inventory

RELEASE_IDENTITY = ("brian", "brian.abc@icloud.com")


def extract_notes(text, version):
    """Extract a unique nonempty bracketed version section outside fences."""
    inventory.release_version(version)
    heading = re.compile(r"^ {0,3}##\s+\[" + re.escape(version) + r"\](?:\s+.*)?$")
    level_two = re.compile(r"^ {0,3}##\s+")
    legacy = re.compile(r"^ {0,3}##\s+" + re.escape(version) + r"(?:\s+.*)?$")
    fence = None
    sections = []
    active = None
    for line in text.splitlines():
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if fence:
            if active is not None:
                active.append(line)
            if marker and marker[1][0] == fence[0] and len(marker[1]) >= fence[1] and not marker[2].strip():
                fence = None
            continue
        if marker:
            fence = (marker[1][0], len(marker[1]))
            if active is not None:
                active.append(line)
            continue
        if legacy.fullmatch(line):
            raise ValueError(f"CHANGELOG version {version} must use the unique bracketed heading")
        if heading.fullmatch(line):
            active = []
            sections.append(active)
        elif level_two.match(line):
            active = None
        elif active is not None:
            active.append(line)
    if len(sections) != 1:
        raise ValueError(f"CHANGELOG requires one unique ## [{version}] section (found {len(sections)})")
    body = "\n".join(sections[0]).strip()
    content = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    if not any(line.strip() and not re.match(r"^\s*(?:#|`{3,}|~{3,})", line) for line in content.splitlines()):
        raise ValueError(f"CHANGELOG section [{version}] is empty")
    return body + "\n"


def notes(root, version, ref=None):
    root = Path(root)
    if ref is None:
        text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    else:
        sha = inventory.resolve_ref(root, ref)
        text = inventory.git(root, "show", f"{sha}:CHANGELOG.md").decode()
    return extract_notes(text, version)


def _verified(root, kind, object_id):
    checked = subprocess.run(["git", f"verify-{kind}", object_id], cwd=root,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return checked.returncode == 0


def _commit_status(root, sha):
    fields = inventory.git(root, "show", "-s", "--format=%an%x00%ae%x00%cn%x00%ce", sha).decode().rstrip("\n").split("\0")
    raw = inventory.git(root, "cat-file", "commit", sha).split(b"\n\n", 1)[0]
    ssh = b"gpgsig -----BEGIN SSH SIGNATURE-----" in raw
    return {
        "identity_ok": tuple(fields[:2]) == RELEASE_IDENTITY and tuple(fields[2:]) == RELEASE_IDENTITY,
        "ssh_signed": ssh, "signature_verified": ssh and _verified(root, "commit", sha),
    }


def _local_tag(root, tag):
    ref = f"refs/tags/{tag}"
    output = inventory.git(root, "for-each-ref", "--format=%(refname)%00%(objectname)%00%(objecttype)", ref)
    for row in output.decode().splitlines():
        name, object_id, kind = row.split("\0")
        if name != ref:
            continue
        commit = inventory.resolve_ref(root, ref)
        if kind != "tag":
            raise ValueError(f"{tag}: existing local tag is not annotated")
        return {"object": object_id, "commit": commit}
    return None


def _verify_local_tag(root, tag, entry):
    raw = inventory.git(root, "cat-file", "tag", entry["object"])
    if b"-----BEGIN SSH SIGNATURE-----" not in raw or not _verified(root, "tag", entry["object"]):
        raise ValueError(f"{tag}: existing local tag does not have a verified trusted SSH signature")


def _remote_tags(root, remote, tags):
    # Only a configured remote name is accepted. The caller explicitly
    # requests inspection; default preview performs no network I/O.
    if remote not in inventory.git(root, "remote").decode().splitlines():
        raise ValueError(f"unknown configured remote: {remote!r}")
    patterns = [f"refs/tags/{tag}{suffix}" for tag in tags for suffix in ("", "^{}")]
    try:
        output = inventory.git(root, "ls-remote", "--tags", "--", remote, *patterns).decode()
    except ValueError as exc:
        raise ValueError("remote tag query failed; publication status is unknown") from exc
    refs = {}
    for line in output.splitlines():
        obj, ref = line.split("\t", 1)
        if ref in refs:
            raise ValueError("duplicate remote tag result")
        refs[ref] = obj
    result = {}
    for tag in tags:
        ref = f"refs/tags/{tag}"
        obj, peeled = refs.get(ref), refs.get(ref + "^{}")
        if obj is None and peeled is None:
            continue
        if obj is None or peeled is None:
            raise ValueError(f"{tag}: remote tag lacks annotated tag and peeled object")
        result[tag] = {"object": obj, "commit": peeled}
    return result


def manual_guidance(entry, sha, *, frozen, clean, commit_status, remote):
    """Show exact commands only after local prerequisites are satisfied.

    This is explicitly not approval or execution. Real upstream consumer,
    CI/evidence and user authorization still gate any manual mutation.
    """
    required_evidence = [
        "Explicit approval for this exact target/version/commit",
        "Successful CI for the exact candidate commit",
        "Real independent upstream consumption with verified version and checksums",
        "Selected candidate's independent consumer qualification",
    ]
    blockers = []
    if not frozen or not clean:
        blockers.append("freeze a clean candidate checkout first")
    if not all(commit_status.values()):
        blockers.append("candidate author/committer and trusted SSH signature not verified")
    if not entry["manifest_ready"]:
        blockers.append(entry["manifest_error"])
    if remote is None:
        blockers.append("inspect the actual configured remote; absence is not established")
    if entry["tag_state"] == "remote-tag-needs-local-verification":
        blockers.append("fetch and verify the existing remote tag locally; never recreate it")
    commands = []
    if not blockers:
        tag = entry["tag"]
        ref = f"refs/tags/{tag}"
        if entry["tag_state"] == "not-present":
            commands.append(["git", "tag", "-s", "-m", f"FastIAM {tag}", tag, sha])
        commands.append(["git", "verify-tag", tag])
        if entry["tag_state"] in ("not-present", "local-only-signed-tag"):
            commands.append(["git", "push", "--atomic", "--no-follow-tags", remote, f"{ref}:{ref}"])
    return {
        "automatic_mutation_supported": False,
        "local_blockers": blockers,
        "external_evidence_unverified": required_evidence,
        "manual_commands_after_evidence_and_approval": commands,
    }


def plan(root, version, *, target=None, ref=None, remote=None):
    """Describe staged publication without claiming remote consumption or CI.

    A dirty default checkout is an explicitly un-frozen worktree preview.
    A ref requests a committed tree. During a phased rollout, previously
    published *other* modules can legitimately point to different commits;
    --target checks the selected module against this exact candidate commit.
    """
    root = Path(root).resolve()
    inventory.release_version(version)
    head = inventory.resolve_ref(root, "HEAD")
    sha = inventory.resolve_ref(root, ref) if ref else head
    dirty = bool(inventory.git(root, "status", "--porcelain=v1", "--untracked-files=all"))
    snapshot = sha if ref or not dirty else None
    body = notes(root, version, snapshot)
    mods = inventory.validate(root, ref=snapshot)
    if target is not None and (target not in mods or mods[target]["role"] != "sdk"):
        raise ValueError(f"unknown or test-only release target: {target!r}")
    dirs = inventory.topology(mods, [d for d, m in mods.items() if m["role"] == "sdk"])
    # Candidate consumer fixtures are the single explicit sample policy. A
    # newly discovered/missing SDK cannot quietly enter/leave a release.
    from candidate import FIXTURES
    if set(dirs) != set(FIXTURES):
        raise ValueError(f"SDK consumer fixture inventory mismatch: "
                         f"missing={sorted(set(dirs) - set(FIXTURES))}, "
                         f"unused={sorted(set(FIXTURES) - set(dirs))}")
    for directory in dirs:
        fixture = root / "tools/testdata" / FIXTURES[directory]
        if not fixture.is_file() or fixture.is_symlink():
            raise ValueError(f"{directory}: independent consumer fixture unavailable")
    tags = {d: inventory.module_tag(d, version) for d in dirs}
    remote_state = _remote_tags(root, remote, tags.values()) if remote else {}
    entries = []
    for directory in dirs:
        tag = tags[directory]
        local = _local_tag(root, tag)
        found = remote_state.get(tag)
        if local and found and local != found:
            raise ValueError(f"{tag}: local and remote tag object/commit differ; stop rather than overwrite")
        if directory == target and (local or found) and (local or found)["commit"] != sha:
            raise ValueError(f"{tag}: existing tag points to another commit; use its exact verified ref or a new version")
        if local:
            _verify_local_tag(root, tag, local)
        try:
            inventory.validate_records(mods, targets=[directory], strict=True, version=version)
            manifest_error = None
        except ValueError as exc:
            manifest_error = str(exc)
        state = ("remote-unchecked" if not remote else
                 "matching-remote-tag" if found and local else
                 "remote-tag-needs-local-verification" if found else
                 "local-only-signed-tag" if local else "not-present")
        entries.append({
            "dir": directory, "path": mods[directory]["path"], "floor": mods[directory]["floor"],
            "tag": tag, "upstream_dirs": inventory.topology(mods, [directory])[:-1],
            "manifest_ready": manifest_error is None, "manifest_error": manifest_error,
            "local_tag": local, "remote_tag": found, "tag_state": state,
            "tag_commit_preflight": _commit_status(root, local["commit"]) if local else None,
            "published_consumer_verified": False, "ci_verified": False,
        })
    status = _commit_status(root, sha)
    return {
        "version": version, "release_title": f"{version} (SDK)", "root_release_tag": version,
        "latest": "-" not in version, "candidate_commit": sha, "head": head,
        "snapshot": "commit" if snapshot else "unfrozen worktree",
        "worktree_clean": not dirty, "commit_preflight": status,
        "remote_checked": remote is not None, "target": target, "modules": entries,
        "integration_dirs": [d for d, m in mods.items() if m["role"] == "integration"],
        "notes": body,
        "manual_target_guidance": manual_guidance(
            next(e for e in entries if e["dir"] == target), sha,
            frozen=bool(snapshot), clean=not dirty and head == sha,
            commit_status=status, remote=remote,
        ) if target is not None else None,
        "next": [
            "Freeze a clean, approved candidate; verify author/committer identity and trusted SSH commit signature.",
            "For each module in dependency order, require real upstream downloads and exact versions/checksums, strict target closure, independent consumer and CI evidence.",
            "Create and push only an explicitly approved signed annotated tag: verify the commit, then git tag -s -m <message> <exact-tag> <approved-sha>, git verify-tag <exact-tag>, and git push --atomic --no-follow-tags <verified-remote> refs/tags/<exact-tag>:refs/tags/<exact-tag>. Verify local/remote tag object and peeled commit; resume verification of any earlier immutable tag, never replace it.",
            "Only after all SDK modules have real published-consumer evidence, create the one root SDK GitHub Release from the approved version section (stable Latest, prerelease non-Latest).",
        ],
        "write_operations": False,
    }
