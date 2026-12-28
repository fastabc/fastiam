"""Run FastRelease unchanged. Recognize exactly one reviewed API baseline transition."""

import argparse
import json
import subprocess
import sys


ROOT = "github.com/fastabc/fastiam"
CUTOVER = "v0.3.5"
# Audited one-time transition: preserve the exact previous signed SDK cohort
# and approved API delta. This is intentionally not a general exception system.
POLICY = {
    "base_version": "v0.3.1",
    "candidate_version": "v0.3.5",
    "tool": "golang.org/x/exp/cmd/apidiff@v0.0.0-20260908205506-85c1c2202aba",
    "policy_blob": "27754b88b4a89feeb126d6a6ccc85c948cf5d01c",
    "baseline_commits": {
        ".": "0c8043bb4f846287c6b181511fcf2694c38fb348",
        "api/gen/authzv1": "0c8043bb4f846287c6b181511fcf2694c38fb348",
        "coord/redis": "e0b52cd16bcb5c5b3425a276b75c0392b5543e59",
        "hasher/argon2": "e0b52cd16bcb5c5b3425a276b75c0392b5543e59",
        "pdp/grpcpdp": "e0b52cd16bcb5c5b3425a276b75c0392b5543e59",
        "sdk/pdpclient": "e0b52cd16bcb5c5b3425a276b75c0392b5543e59",
        "store/gorm": "e0b52cd16bcb5c5b3425a276b75c0392b5543e59"
    },
    "root_changes": {
        "Incompatible changes": [
            "Runtime.IAM: removed",
            "./store/kv.NewStore: removed"
        ],
        "Compatible changes": [
            "./policy.(*Engine).DryRunRoleReportOnSnapshot: added",
            "./httpapi/identity.Config.AvatarHosts: added",
            "./httpapi/identity.Config.CookieOnly: added",
            "./httpapi/identity.Config.DisablePersonalTokens: added",
            "./httpapi/identity.Config.DisableSelfRegister: added",
            "./httpapi/identity.Config.EnablePasswordChange: added",
            "./httpapi/identity.Config.EnableProfileWrite: added",
            "./httpapi/identity.Config.GeoLookup: added",
            "./httpapi/identity.Config.Invitations: added",
            "./domain/identity.Principal.Username: added",
            "./domain/identity.SessionGeo: added",
            "./store/kv.DefaultObjStoreKind: added",
            "./store/kv.NewObjectStoreBackend: added",
            "./store/kv.ObjectStoreBackend: added",
            "./store/kv.ObjectStoreConfig: added",
            "./scope.(*Service).NotifyPurged: added",
            "./iam.(*AuthService).ChangePasswordAndRotateSession: added",
            "./iam.(*AuthService).UpdateProfile: added",
            "./iam.(*InvitationService).AuthorizedFor: added",
            "./iam.ProfilePatch: added",
            "Runtime.Identity: added",
            "package github.com/fastabc/fastiam/coord/objstorecoord: added",
            "package github.com/fastabc/fastiam/httpapi/admin: added"
        ]
    }
}
REJECTED = ("fastrelease: API compatibility gate rejected changes; review module report "
            "(patch releases cannot add API; breaking changes require a separate reviewed migration)")


def changes(text):
    groups = {}
    key = None
    for line in text.splitlines():
        if line in ("Compatible changes:", "Incompatible changes:") and line[:-1] not in groups:
            key = line[:-1]
            groups[key] = []
        elif key and line.startswith("- "):
            groups[key].append(line[2:])
        else:
            raise ValueError(f"unexpected API diff line: {line}")
    return {name: sorted(items) for name, items in groups.items()}


def check(report, policy, ref, base, version):
    if not (report["scope"] == "frozen-public-go-api-native" and report["cgo"] is False
            and report["tool"] == policy["tool"] and report["policy_blob"] == policy["policy_blob"]
            and report["base_version"] == policy["base_version"] == base
            and report["candidate_version"] == policy["candidate_version"] == version == CUTOVER):
        raise ValueError("unexpected FastRelease scope, policy, tool or release versions")
    cohort = policy["baseline_commits"]
    rows = report["results"]
    if sorted(r["directory"] for r in rows) != sorted(cohort):
        raise ValueError("expected the full seven-module cohort exactly once")
    for r in rows:
        d = r["directory"]
        if not (r["module"] == (ROOT if d == "." else f"{ROOT}/{d}")
                and r["candidate_commit"] == ref and r["baseline_commit"] == cohort[d]
                and r["base_version"] == base and r["candidate_version"] == version):
            raise ValueError(f"{d}: module, commit or version mismatch")
        if d == ".":
            expected = {k: sorted(v) for k, v in policy["root_changes"].items()}
            if r["status"] != "checked" or r["compatible"] is not False or changes(r["changes"]) != expected:
                raise ValueError("root API changes differ from the reviewed migration")
        elif r["status"] not in ("checked", "unchanged") or r["compatible"] is not True or r.get("changes"):
            raise ValueError(f"{d}: unexpected satellite API changes or missing check")


def run(args):
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--base", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--ref", default="HEAD")
    opts, _ = parser.parse_known_args(args)
    # No special handling for any other version; the unmodified tool decides.
    if opts.version != CUTOVER:
        return subprocess.run(args, check=False).returncode
    if opts.base != "v0.3.1":
        raise ValueError("v0.3.5 must be checked against the complete v0.3.1 cohort")
    # Resolve before checking: a moving ref must not change the expected identity.
    ref = subprocess.check_output(["git", "rev-parse", "--verify", f"{opts.ref}^{{commit}}"], text=True).strip()
    result = subprocess.run(args, capture_output=True, check=False)
    sys.stdout.buffer.write(result.stdout)
    if result.returncode != 1 or result.stderr.decode().strip() != REJECTED:
        sys.stderr.buffer.write(result.stderr)
        raise ValueError("expected the native API-policy rejection, not success or a tool error")
    check(json.loads(result.stdout), POLICY, ref, opts.base, opts.version)
    print(f"Reviewed API baseline transition {opts.base} -> {opts.version} accepted for {ref}; "
          "native report preserved (root migration, six unchanged public APIs).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run(sys.argv[1:]))
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"API gate failed: {error}")
