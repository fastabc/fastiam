package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
)

type policyMatchOutcome struct {
	hasAllow    bool
	hasDeny     bool
	allowSource string
	matchedRole string
	denySource  string
	condErrors  []string
}

func buildDenyDecision(rev int64, step int, name, reason string, wantTrace, wantReason bool, trace []authz.PolicyTraceStep) authz.PolicyDecision {
	if wantTrace {
		trace = append(trace, authz.PolicyTraceStep{Step: step, Name: name, Status: authz.TraceDeny, Detail: reason})
		return authz.PolicyDecision{Allowed: false, Reason: reason, Revision: rev, Trace: trace}
	}
	if wantReason {
		return authz.PolicyDecision{Allowed: false, Reason: reason, Revision: rev}
	}
	return authz.PolicyDecision{Allowed: false, Revision: rev}
}

func (snap *policySnapshot) checkAccountAndRealm(
	ctx context.Context,
	st storage.Store,
	principal domainid.Principal,
	now time.Time,
	accountCache map[accountCacheKey]*domainid.Account,
	wantTrace, wantReason bool,
	trace []authz.PolicyTraceStep,
) (domainid.Realm, domainid.Account, []authz.PolicyTraceStep, bool, authz.PolicyDecision, error) {
	realmObj, ok := snap.realms[principal.RealmID]
	if !ok {
		if !wantTrace && !wantReason {
			return domainid.Realm{}, domainid.Account{}, trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}, nil
		}
		return domainid.Realm{}, domainid.Account{}, trace, true, buildDenyDecision(snap.version, 1, "Account & Realm", fmt.Sprintf("realm %q not found", principal.RealmID), wantTrace, wantReason, trace), nil
	}
	if !realmObj.Enabled {
		if !wantTrace && !wantReason {
			return domainid.Realm{}, domainid.Account{}, trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}, nil
		}
		return domainid.Realm{}, domainid.Account{}, trace, true, buildDenyDecision(snap.version, 1, "Account & Realm", fmt.Sprintf("realm %q is disabled", realmObj.ID), wantTrace, wantReason, trace), nil
	}
	account, found, err := loadAccountCached(ctx, st, realmObj.ID, principal.AccountID, accountCache)
	if err != nil {
		return domainid.Realm{}, domainid.Account{}, trace, false, authz.PolicyDecision{}, err
	}
	if !found {
		if !wantTrace && !wantReason {
			return domainid.Realm{}, domainid.Account{}, trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}, nil
		}
		return domainid.Realm{}, domainid.Account{}, trace, true, buildDenyDecision(snap.version, 1, "Account & Realm", fmt.Sprintf("account %q not found in realm %q", principal.AccountID, realmObj.ID), wantTrace, wantReason, trace), nil
	}
	avail := domainid.EvaluateAccountAvailability(account, now)
	if !avail.Available {
		if !wantTrace && !wantReason {
			return domainid.Realm{}, domainid.Account{}, trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}, nil
		}
		return domainid.Realm{}, domainid.Account{}, trace, true, buildDenyDecision(snap.version, 1, "Account & Realm", "account "+avail.ReasonCode, wantTrace, wantReason, trace), nil
	}
	if wantTrace {
		realmKindLabel := "business"
		if realmObj.System {
			realmKindLabel = "system"
		}
		trace = append(trace, authz.PolicyTraceStep{
			Step:   1,
			Name:   "Account & Realm",
			Status: authz.TracePass,
			Detail: fmt.Sprintf("account=%s realm=%s (%s) active", account.ID, realmObj.ID, realmKindLabel),
		})
	}
	return realmObj, account, trace, false, authz.PolicyDecision{}, nil
}

func (snap *policySnapshot) checkRealmAndRootScope(
	realmObj domainid.Realm,
	targetScopeID, permission string,
	wantTrace, wantReason bool,
	trace []authz.PolicyTraceStep,
) ([]authz.ScopeNode, authz.ScopeNode, []authz.PolicyTraceStep, bool, authz.PolicyDecision) {
	if targetScopeID == "" {
		targetScopeID = authz.RootScopeID
	}
	ancestors, ok := snap.resolveAncestors(targetScopeID)
	if !ok {
		if !wantTrace && !wantReason {
			return nil, authz.ScopeNode{}, trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}
		}
		return nil, authz.ScopeNode{}, trace, true, buildDenyDecision(snap.version, 2, "Realm RootScope & Boundary", fmt.Sprintf("target scope %q not found", targetScopeID), wantTrace, wantReason, trace)
	}
	targetNode := ancestors[len(ancestors)-1]

	rootNode, ok := snap.scopesByID[realmObj.RootScopeID]
	if !ok {
		if !wantTrace && !wantReason {
			return nil, authz.ScopeNode{}, trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}
		}
		return nil, authz.ScopeNode{}, trace, true, buildDenyDecision(snap.version, 2, "Realm RootScope & Boundary", fmt.Sprintf("realm root scope %q not found", realmObj.RootScopeID), wantTrace, wantReason, trace)
	}
	if !scope.IsWithinSubtree(targetNode.Path, rootNode.Path) {
		if !wantTrace && !wantReason {
			return nil, authz.ScopeNode{}, trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}
		}
		return nil, authz.ScopeNode{}, trace, true, buildDenyDecision(snap.version, 2, "Realm RootScope & Boundary", fmt.Sprintf("target %s is outside realm root scope %s", targetNode.Path, rootNode.Path), wantTrace, wantReason, trace)
	}
	if !realmObj.System {
		if bErr := snap.realmBoundaryErr[realmObj.ID]; bErr != nil {
			if !wantTrace && !wantReason {
				return nil, authz.ScopeNode{}, trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}
			}
			return nil, authz.ScopeNode{}, trace, true, buildDenyDecision(snap.version, 2, "Realm RootScope & Boundary", fmt.Sprintf("invalid realm boundary: %v", bErr), wantTrace, wantReason, trace)
		}
		if domain.IsPlatformReservedWith(permission, snap.reservedResourcePrefixes) {
			if !wantTrace && !wantReason {
				return nil, authz.ScopeNode{}, trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}
			}
			return nil, authz.ScopeNode{}, trace, true, buildDenyDecision(snap.version, 2, "Realm RootScope & Boundary", fmt.Sprintf("platform-reserved permission %q blocked for non-system realm", permission), wantTrace, wantReason, trace)
		}
	}
	if !MatchAnyPattern(realmObj.Boundary, permission) {
		if !wantTrace && !wantReason {
			return nil, authz.ScopeNode{}, trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}
		}
		return nil, authz.ScopeNode{}, trace, true, buildDenyDecision(snap.version, 2, "Realm RootScope & Boundary", fmt.Sprintf("permission %q exceeds realm %q boundary", permission, realmObj.ID), wantTrace, wantReason, trace)
	}
	if wantTrace {
		trace = append(trace, authz.PolicyTraceStep{
			Step:   2,
			Name:   "Realm RootScope & Boundary",
			Status: authz.TracePass,
			Detail: fmt.Sprintf("target=%s within root=%s and boundary permits %s", targetNode.Path, rootNode.Path, permission),
		})
	}
	return ancestors, targetNode, trace, false, authz.PolicyDecision{}
}

func (snap *policySnapshot) checkCredentialCeiling(
	principal domainid.Principal,
	targetNode authz.ScopeNode,
	permission string,
	wantTrace, wantReason bool,
	trace []authz.PolicyTraceStep,
) ([]authz.PolicyTraceStep, bool, authz.PolicyDecision) {
	if principal.CredentialKind == domainid.AuthenticatedClientCredentials &&
		(principal.Ceiling == nil || !principal.Ceiling.ExactScope) {
		return trace, true, buildDenyDecision(snap.version, 3, "Credential Ceiling", "machine credential requires an exact ceiling", wantTrace, wantReason, trace)
	}
	if c := principal.Ceiling; c != nil {
		if !snap.credentialScopeAllows(c, targetNode) {
			return trace, true, buildDenyDecision(snap.version, 3, "Credential Ceiling", "target outside credential scope", wantTrace, wantReason, trace)
		}
		if !MatchAnyPattern(c.Permissions, permission) {
			if !wantTrace && !wantReason {
				return trace, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}
			}
			return trace, true, buildDenyDecision(snap.version, 3, "Credential Ceiling", fmt.Sprintf("permission %q not in credential ceiling", permission), wantTrace, wantReason, trace)
		}
		if wantTrace {
			trace = append(trace, authz.PolicyTraceStep{Step: 3, Name: "Credential Ceiling", Status: authz.TracePass, Detail: "credential scope and permissions permit request"})
		}
	} else if wantTrace {
		trace = append(trace, authz.PolicyTraceStep{Step: 3, Name: "Credential Ceiling", Status: authz.TraceSkip, Detail: "no credential ceiling attached"})
	}
	return trace, false, authz.PolicyDecision{}
}

func checkScopeBoundaries(
	rev int64,
	ancestors []authz.ScopeNode,
	targetNode authz.ScopeNode,
	permission string,
	wantTrace, wantReason bool,
	trace []authz.PolicyTraceStep,
) ([]authz.PolicyTraceStep, bool, authz.PolicyDecision) {
	for i := range ancestors {
		node := &ancestors[i]
		if len(node.Boundary) == 0 {
			continue
		}
		if !MatchAnyPattern(node.Boundary, permission) {
			if !wantTrace && !wantReason {
				return trace, true, authz.PolicyDecision{Allowed: false, Revision: rev}
			}
			return trace, true, buildDenyDecision(rev, 4, "Scope Boundary", fmt.Sprintf("blocked by boundary on scope %q (%s)", node.ID, node.Path), wantTrace, wantReason, trace)
		}
	}
	if wantTrace {
		trace = append(trace, authz.PolicyTraceStep{
			Step:   4,
			Name:   "Scope Boundary",
			Status: authz.TracePass,
			Detail: fmt.Sprintf("checked %d ancestor nodes along %s", len(ancestors), targetNode.Path),
		})
	}
	return trace, false, authz.PolicyDecision{}
}

// activeBindingRole is the shared eligibility gate for decisions and attribution.
func (snap *policySnapshot) activeBindingRole(b *authz.PolicyBinding, node *authz.ScopeNode, targetID string, realm domainid.Realm, now time.Time, overrides map[string]compiledRole) (compiledRole, bool) {
	if b.ScopeID != node.ID || (node.ID != targetID && !b.Inheritable) || !isTimeActive(now, b.StartsAt, b.ExpiresAt) {
		return compiledRole{}, false
	}
	role, ok := snap.roleByID(b.RoleID, overrides)
	if !ok || role.raw.SystemRealmOnly != realm.System || (role.raw.RealmID != "" && role.raw.RealmID != realm.ID) {
		return compiledRole{}, false
	}
	rs, ok := snap.scopesByID[role.raw.ScopeID]
	if !ok || !scope.IsWithinSubtree(node.Path, rs.Path) || (len(role.raw.AllowedScopeKinds) != 0 && !slices.Contains(role.raw.AllowedScopeKinds, node.Kind)) {
		return compiledRole{}, false
	}
	return role, true
}

func (snap *policySnapshot) evaluatePolicyBindings(
	realmObj domainid.Realm,
	account domainid.Account,
	groupSet map[string]bool,
	ancestors []authz.ScopeNode,
	targetNode authz.ScopeNode,
	permission string,
	roleOverrides map[string]compiledRole,
	evalCtx *lazyEvalContext,
	now time.Time,
	wantTrace, wantReason bool,
) (policyMatchOutcome, bool, authz.PolicyDecision) {
	var out policyMatchOutcome
	candidates := snap.subjectBindings(realmObj.ID, account.ID, groupSet)
	for i := range ancestors {
		node := &ancestors[i]
		for _, idx := range candidates {
			b := &snap.allBindings[idx]
			role, ok := snap.activeBindingRole(b, node, targetNode.ID, realmObj, now, roleOverrides)
			if !ok {
				continue
			}
			res := evaluateRoleChain(snap, roleOverrides, role.raw.ID, node.Path, realmObj.System, realmObj.ID, permission, evalCtx, wantTrace)
			if wantTrace && len(res.condErrs) > 0 {
				out.condErrors = append(out.condErrors, res.condErrs...)
			}
			switch res.effect {
			case authz.EffectDeny:
				out.hasDeny = true
				if !wantTrace {
					if !wantReason {
						return out, true, authz.PolicyDecision{Allowed: false, Revision: snap.version}
					}
					return out, true, authz.PolicyDecision{
						Allowed:  false,
						Reason:   fmt.Sprintf("explicit DENY via binding %s (role %s at %s%s)", b.ID, res.roleID, node.ID, res.detailSuffix),
						Revision: snap.version,
					}
				}
				if out.denySource == "" {
					out.denySource = fmt.Sprintf("binding %s (role %s at %s%s)", b.ID, res.roleID, node.ID, res.detailSuffix)
				}
			case authz.EffectAllow:
				out.hasAllow = true
				if out.matchedRole == "" {
					out.matchedRole = res.roleID
				}
				if wantTrace && out.allowSource == "" {
					out.allowSource = fmt.Sprintf("binding %s (role %s at %s)", b.ID, res.roleID, node.ID)
				}
			}
		}
	}
	return out, false, authz.PolicyDecision{}
}

// resourceGrantEffect is shared by enforcement and reporting. A malformed or
// missing constraint must never let an allow through or disable a matching deny.
func resourceGrantEffect(g *authz.ResourceGrant, accountID string, groups map[string]bool, perm string, now time.Time, target any, lookup func(string) ResourceConstraint) (authz.Effect, string) {
	if !isTimeActive(now, g.StartsAt, g.ExpiresAt) || !matchesSubject(g.SubjectType, g.SubjectID, accountID, groups) || !MatchPattern(g.Action, perm) {
		return "", ""
	}
	effect := authz.Effect(strings.ToUpper(string(g.Effect)))
	if len(g.ConstraintJSON) == 0 {
		return effect, ""
	}
	var c ResourceConstraint
	if lookup != nil {
		c = lookup(g.ResourceType)
	}
	rule, err := parseConstraint(c, g.ResourceType, []string{g.Action}, g.ConstraintJSON)
	if err != nil || absentValue(target) {
		if effect == authz.EffectDeny {
			if err != nil {
				return effect, "fail-closed invalid constraint"
			}
			return effect, "fail-closed missing constraint target"
		}
		return "", ""
	}
	if !rule.Covers(target) {
		return "", ""
	}
	return effect, ""
}

func evaluateResourceGrants(
	ctx context.Context,
	st storage.Store,
	rev int64,
	realmID string,
	targetNodeID string,
	resource *authz.ResourceRef,
	constraintTarget any,
	lookupConstraint func(string) ResourceConstraint,
	accountID string,
	groupSet map[string]bool,
	permission string,
	now time.Time,
	wantTrace, wantReason bool,
	out policyMatchOutcome,
) (policyMatchOutcome, bool, authz.PolicyDecision, error) {
	if resource == nil {
		return out, false, authz.PolicyDecision{}, nil
	}
	grants, err := st.ListGrantsForResource(ctx, realmID, targetNodeID, resource.Type, resource.ID)
	if err != nil {
		return out, false, authz.PolicyDecision{}, err
	}
	for j := range grants {
		g := &grants[j]
		effect, reason := resourceGrantEffect(g, accountID, groupSet, permission, now, constraintTarget, lookupConstraint)
		switch effect {
		case authz.EffectDeny:
			out.hasDeny = true
			if !wantTrace && !wantReason {
				return out, true, authz.PolicyDecision{Revision: rev}, nil
			}
			if out.denySource == "" {
				if reason != "" {
					out.denySource = fmt.Sprintf("resource_grant %s [%s]", g.ID, reason)
				} else {
					out.denySource = fmt.Sprintf("resource_grant %s (%s:%s)", g.ID, g.ResourceType, g.ResourceID)
				}
			}
			if !wantTrace {
				return out, true, authz.PolicyDecision{Reason: "explicit DENY via " + out.denySource, Revision: rev}, nil
			}
		case authz.EffectAllow:
			out.hasAllow = true
			if wantTrace && out.allowSource == "" {
				out.allowSource = fmt.Sprintf("resource_grant %s (%s:%s)", g.ID, g.ResourceType, g.ResourceID)
			}
		}
	}
	return out, false, authz.PolicyDecision{}, nil
}

func resolveFinalDecision(
	rev int64,
	groupCount int,
	out policyMatchOutcome,
	wantTrace, wantReason bool,
	trace []authz.PolicyTraceStep,
) authz.PolicyDecision {
	if wantTrace {
		step5Status := authz.TracePass
		step5Detail := fmt.Sprintf("groups=%d allow=%v deny=%v", groupCount, out.hasAllow, out.hasDeny)
		if len(out.condErrors) > 0 {
			step5Status = authz.TraceError
			step5Detail = fmt.Sprintf("%s; condition_errors=[%s]", step5Detail, strings.Join(out.condErrors, "; "))
		}
		trace = append(trace, authz.PolicyTraceStep{
			Step:   5,
			Name:   "RBAC + ABAC + ResourceGrant",
			Status: step5Status,
			Detail: step5Detail,
		})
	}
	if out.hasDeny {
		return buildDenyDecision(rev, 6, "Final Decision", "explicit DENY via "+out.denySource, wantTrace, wantReason, trace)
	}
	if out.hasAllow {
		if wantTrace {
			trace = append(trace, authz.PolicyTraceStep{Step: 6, Name: "Final Decision", Status: authz.TraceAllow, Detail: "allowed via " + out.allowSource})
			return authz.PolicyDecision{Allowed: true, Reason: "allowed via " + out.allowSource, MatchedRole: out.matchedRole, Revision: rev, Trace: trace}
		}
		return authz.PolicyDecision{Allowed: true, MatchedRole: out.matchedRole, Revision: rev}
	}
	return buildDenyDecision(rev, 6, "Final Decision", "default DENY (no matching ALLOW rule)", wantTrace, wantReason, trace)
}
