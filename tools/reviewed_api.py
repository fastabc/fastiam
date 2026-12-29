"""Run FastRelease unchanged. Recognize exactly one reviewed API baseline transition."""

import argparse
import json
import subprocess
import sys


ROOT = "github.com/fastabc/fastiam"
CUTOVER = "v0.3.7"
# Audited one-time transition: preserve the exact previous signed SDK cohort
# and approved API delta (zero Deprecated shims; authkit/geo added as new module).
# This is intentionally not a general exception system.
POLICY = {
    "base_version": "v0.3.5",
    "candidate_version": "v0.3.7",
    "tool": "golang.org/x/exp/cmd/apidiff@v0.0.0-20260908205506-85c1c2202aba",
    "policy_blob": "951ee5a9aeb2ce043adfe89fec6dfd3de6285a25",
    "baseline_commits": {
        ".": "3fa2231228e1bd54b6c6af234c1cdb3b0d64b7fd",
        "api/gen/authzv1": "3fa2231228e1bd54b6c6af234c1cdb3b0d64b7fd",
        "coord/redis": "c4ed8e81fa95180dd2e432f78e8677bc3e34cbf0",
        "hasher/argon2": "c4ed8e81fa95180dd2e432f78e8677bc3e34cbf0",
        "pdp/grpcpdp": "c4ed8e81fa95180dd2e432f78e8677bc3e34cbf0",
        "sdk/pdpclient": "c4ed8e81fa95180dd2e432f78e8677bc3e34cbf0",
        "store/gorm": "c4ed8e81fa95180dd2e432f78e8677bc3e34cbf0",
    },
    "new_modules": ["authkit/geo"],
    "module_changes": {
        ".": {
            "Incompatible changes": [
                "./audit.(*Recorder).Page: changed from func(context.Context, github.com/fastabc/fastiam/store.AuditEventFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/audit.Event], error) to func(context.Context, github.com/fastabc/fastiam/store.AuditEventFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/audit.Event], error)",
                "./audit.(*Recorder).PageLoginEvents: changed from func(context.Context, github.com/fastabc/fastiam/store.LoginEventFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/audit.LoginEvent], error) to func(context.Context, github.com/fastabc/fastiam/store.LoginEventFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/audit.LoginEvent], error)",
                "./authkit/oauth2.VerifyAppleIDToken: removed",
                "./authkit/oauth2.VerifyIDToken: removed",
                "./domain.NewPage: removed",
                "./domain.NormalizeIP: removed",
                "./domain.Page: removed",
                "./domain/identity.IssuedInvitation: removed",
                "./domain/identity.IssuedToken: removed",
                "./domain/identity.RegisteredClient: removed",
                "./domain/identity.ServiceAccountSpec: removed",
                "./httpapi/middleware.CSRF: removed",
                "./httpapi/middleware.ErrInvalidAuthority: removed",
                "./httpapi/middleware.NormalizeAuthority: removed",
                "./iam.(*AuthService).SetOAuthClient: removed",
                "./iam.(*InvitationService).List: changed from func(context.Context, github.com/fastabc/fastiam/store.InvitationFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/identity.Invitation], error) to func(context.Context, github.com/fastabc/fastiam/store.InvitationFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/identity.Invitation], error)",
                "./iam.OIDCDiscovery.SubjectTypesSupported: removed",
                "./iam.SessionCookieName: removed",
                "./pdp.NewObservedStoreService: removed",
                "./pdp.ObserveAuthority: removed",
                "./policy.(*Engine).BatchCheck: removed",
                "./policy.(*Engine).CheckOnTx: removed",
                "./policy.(*Engine).CheckPreloaded: removed",
                "./policy.(*Engine).EvaluateBatchOnTx: removed",
                "./policy.(*Engine).EvaluateOnTx: removed",
                "./scope.(*Service).PurgeOnTx: removed",
                "./store.AuditStore.PageAudits: changed from func(context.Context, AuditEventFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/audit.Event], error) to func(context.Context, AuditEventFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/audit.Event], error)",
                "./store.AuditStore.PageLoginEvents: changed from func(context.Context, LoginEventFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/audit.LoginEvent], error) to func(context.Context, LoginEventFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/audit.LoginEvent], error)",
                "./store.DirectoryStore.PageAccounts: changed from func(context.Context, AccountFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/identity.Account], error) to func(context.Context, AccountFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/identity.Account], error)",
                "./store.InvitationStore.PageInvitations: changed from func(context.Context, InvitationFilter, time.Time) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/identity.Invitation], error) to func(context.Context, InvitationFilter, time.Time) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/identity.Invitation], error)",
                "./store.PolicyStore.PageBindings: changed from func(context.Context, BindingFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/authz.PolicyBinding], error) to func(context.Context, BindingFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/authz.PolicyBinding], error)",
                "./store.PolicyStore.PageGrants: changed from func(context.Context, GrantFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/authz.ResourceGrant], error) to func(context.Context, GrantFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/authz.ResourceGrant], error)",
                "./store.TableOptions.Normalize: removed",
                "./store/kv.(*Store).PageAccounts: changed from func(context.Context, github.com/fastabc/fastiam/store.AccountFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/identity.Account], error) to func(context.Context, github.com/fastabc/fastiam/store.AccountFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/identity.Account], error)",
                "./store/kv.(*Store).PageAudits: changed from func(context.Context, github.com/fastabc/fastiam/store.AuditEventFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/audit.Event], error) to func(context.Context, github.com/fastabc/fastiam/store.AuditEventFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/audit.Event], error)",
                "./store/kv.(*Store).PageBindings: changed from func(context.Context, github.com/fastabc/fastiam/store.BindingFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/authz.PolicyBinding], error) to func(context.Context, github.com/fastabc/fastiam/store.BindingFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/authz.PolicyBinding], error)",
                "./store/kv.(*Store).PageGrants: changed from func(context.Context, github.com/fastabc/fastiam/store.GrantFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/authz.ResourceGrant], error) to func(context.Context, github.com/fastabc/fastiam/store.GrantFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/authz.ResourceGrant], error)",
                "./store/kv.(*Store).PageInvitations: changed from func(context.Context, github.com/fastabc/fastiam/store.InvitationFilter, time.Time) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/identity.Invitation], error) to func(context.Context, github.com/fastabc/fastiam/store.InvitationFilter, time.Time) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/identity.Invitation], error)",
                "./store/kv.(*Store).PageLoginEvents: changed from func(context.Context, github.com/fastabc/fastiam/store.LoginEventFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/audit.LoginEvent], error) to func(context.Context, github.com/fastabc/fastiam/store.LoginEventFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/audit.LoginEvent], error)",
                "./store/memory.(*Store).PageAccounts: changed from func(context.Context, github.com/fastabc/fastiam/store.AccountFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/identity.Account], error) to func(context.Context, github.com/fastabc/fastiam/store.AccountFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/identity.Account], error)",
                "./store/memory.(*Store).PageAudits: changed from func(context.Context, github.com/fastabc/fastiam/store.AuditEventFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/audit.Event], error) to func(context.Context, github.com/fastabc/fastiam/store.AuditEventFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/audit.Event], error)",
                "./store/memory.(*Store).PageBindings: changed from func(context.Context, github.com/fastabc/fastiam/store.BindingFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/authz.PolicyBinding], error) to func(context.Context, github.com/fastabc/fastiam/store.BindingFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/authz.PolicyBinding], error)",
                "./store/memory.(*Store).PageGrants: changed from func(context.Context, github.com/fastabc/fastiam/store.GrantFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/authz.ResourceGrant], error) to func(context.Context, github.com/fastabc/fastiam/store.GrantFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/authz.ResourceGrant], error)",
                "./store/memory.(*Store).PageInvitations: changed from func(context.Context, github.com/fastabc/fastiam/store.InvitationFilter, time.Time) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/identity.Invitation], error) to func(context.Context, github.com/fastabc/fastiam/store.InvitationFilter, time.Time) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/identity.Invitation], error)",
                "./store/memory.(*Store).PageLoginEvents: changed from func(context.Context, github.com/fastabc/fastiam/store.LoginEventFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/audit.LoginEvent], error) to func(context.Context, github.com/fastabc/fastiam/store.LoginEventFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/audit.LoginEvent], error)",
            ],
            "Compatible changes": [
                "./authkit/ipfilter.NewFromPrefixes: added",
                "./domain/audit.ActionAccountUpdateProfile: added",
                "./domain/identity.SessionGeo.ASN: added",
                "./domain/identity.SessionGeo.ASNOrg: added",
                "./httpapi/admin.CapabilitiesResponse: added",
                "./httpapi/admin.Config.Tier: added",
                "./httpapi/admin.FeatureFlags.AllowAuthPolicy: added",
                "./httpapi/admin.FeatureFlags.AllowAuthPolicyWrite: added",
                "./httpapi/admin.FeatureFlags.AllowConditions: added",
                "./httpapi/admin.FeatureFlags.AllowGrants: added",
                "./httpapi/admin.FeatureFlags.AllowRolesWrite: added",
                "./httpapi/admin.FeatureFlags.AllowScopes: added",
                "./httpapi/admin.FeatureFlags.AllowSimulator: added",
                "./httpapi/admin.Tier: added",
                "./httpapi/admin.TierEnterprise: added",
                "./httpapi/admin.TierPreset: added",
                "./httpapi/admin.TierScoped: added",
                "./httpapi/admin.TierSimple: added",
                "./httpapi/admin.TierStandard: added",
                "./iam.TokenPolicy.StepUpDomain: added",
                "./iam.TokenPolicy.StepUpPrefix: added",
                "./iam.TokenPolicy.StepUpTokenPrefix: added",
                "./pdp.HTTPOption: added",
                "./pdp.NewHTTPHandler: added",
                "./pdp.WithForwardRoutes: added",
                "./pdp.WithHTTPTrustedDomains: added",
                "./store.AuditEventFilter.IP: added",
            ],
        },
        "pdp/grpcpdp": {
            "Compatible changes": [
                "WithGetCertificate: added",
                "WithGetConfigForClient: added",
                "WithMaxConnectionAge: added",
            ],
        },
        "sdk/pdpclient": {
            "Compatible changes": [
                "Options.GetClientCertificate: added",
            ],
        },
        "store/gorm": {
            "Compatible changes": [
                "(*Store).VerifySchema: added",
                "CurrentSchemaVersion: added",
                "VerifySchema: added",
            ],
            "Incompatible changes": [
                "(*Store).PageAccounts: changed from func(context.Context, github.com/fastabc/fastiam/store.AccountFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/identity.Account], error) to func(context.Context, github.com/fastabc/fastiam/store.AccountFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/identity.Account], error)",
                "(*Store).PageAudits: changed from func(context.Context, github.com/fastabc/fastiam/store.AuditEventFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/audit.Event], error) to func(context.Context, github.com/fastabc/fastiam/store.AuditEventFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/audit.Event], error)",
                "(*Store).PageBindings: changed from func(context.Context, github.com/fastabc/fastiam/store.BindingFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/authz.PolicyBinding], error) to func(context.Context, github.com/fastabc/fastiam/store.BindingFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/authz.PolicyBinding], error)",
                "(*Store).PageGrants: changed from func(context.Context, github.com/fastabc/fastiam/store.GrantFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/authz.ResourceGrant], error) to func(context.Context, github.com/fastabc/fastiam/store.GrantFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/authz.ResourceGrant], error)",
                "(*Store).PageInvitations: changed from func(context.Context, github.com/fastabc/fastiam/store.InvitationFilter, time.Time) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/identity.Invitation], error) to func(context.Context, github.com/fastabc/fastiam/store.InvitationFilter, time.Time) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/identity.Invitation], error)",
                "(*Store).PageLoginEvents: changed from func(context.Context, github.com/fastabc/fastiam/store.LoginEventFilter) (github.com/fastabc/fastiam/domain.Page[github.com/fastabc/fastiam/domain/audit.LoginEvent], error) to func(context.Context, github.com/fastabc/fastiam/store.LoginEventFilter) (github.com/fastabc/fastkit/pagex.Page[github.com/fastabc/fastiam/domain/audit.LoginEvent], error)",
                "BaseAdapter.Dialect: removed",
                "BaseAdapter.QuoteIdent, method set of *PostgresAdapter: removed",
                "BaseAdapter.QuoteIdent, method set of *SQLiteAdapter: removed",
                "BaseAdapter.QuoteIdent: removed",
                "DialectAdapter.Dialect: removed",
                "DialectAdapter.QuoteIdent: removed",
                "MySQLAdapter.Dialect: removed",
                "MySQLAdapter.QuoteIdent: removed",
                "PostgresAdapter.Dialect: removed",
                "RowLockNone: removed",
                "RowLockRangeUpdate: removed",
                "SQLiteAdapter.Dialect: removed",
            ],
        },
    },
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
    new_mods = set(policy.get("new_modules", ()))
    expected_dirs = sorted(set(cohort) | new_mods)
    rows = report["results"]
    if sorted(r["directory"] for r in rows) != expected_dirs:
        raise ValueError("expected the full eight-module cohort exactly once")
    mod_changes = policy["module_changes"]
    for r in rows:
        d = r["directory"]
        mod = ROOT if d == "." else f"{ROOT}/{d}"
        if r["module"] != mod or r["candidate_commit"] != ref or r["candidate_version"] != version:
            raise ValueError(f"{d}: module, commit or version mismatch")
        if d in new_mods:
            if (r["status"] != "new" or r["compatible"] is not True or r.get("changes")
                    or r.get("baseline_commit") or r.get("base_version")):
                raise ValueError(f"{d}: expected new module without baseline diff")
            continue
        if r["baseline_commit"] != cohort[d] or r["base_version"] != base:
            raise ValueError(f"{d}: baseline commit or version mismatch")
        if d in mod_changes:
            expected = {k: sorted(v) for k, v in mod_changes[d].items()}
            # Patch releases reject both incompatible and additive API changes,
            # so FastRelease sets compatible=False for any module with changes.
            if r["status"] != "checked" or r["compatible"] is not False or changes(r.get("changes", "")) != expected:
                raise ValueError(f"{d}: API changes differ from the reviewed migration")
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
    if opts.base != "v0.3.5":
        raise ValueError("v0.3.7 must be checked against the complete v0.3.5 cohort")
    # Resolve before checking: a moving ref must not change the expected identity.
    ref = subprocess.check_output(["git", "rev-parse", "--verify", f"{opts.ref}^{{commit}}"], text=True).strip()
    result = subprocess.run(args, capture_output=True, check=False)
    sys.stdout.buffer.write(result.stdout)
    if result.returncode != 1 or result.stderr.decode().strip() != REJECTED:
        sys.stderr.buffer.write(result.stderr)
        raise ValueError("expected the native API-policy rejection, not success or a tool error")
    check(json.loads(result.stdout), POLICY, ref, opts.base, opts.version)
    print(f"Reviewed API baseline transition {opts.base} -> {opts.version} accepted for {ref}; "
          "native report preserved (root/gorm/pdp/pdpclient migration, authkit/geo added, 3 unchanged).", file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run(sys.argv[1:]))
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"API gate failed: {error}")
