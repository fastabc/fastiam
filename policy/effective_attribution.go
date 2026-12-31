package policy

import (
	"context"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
)

// EffectiveSource identifies a binding or grant contributing to an effective permission.
type EffectiveSource struct {
	Kind             string            `json:"kind"` // "binding" | "grant"
	ID               string            `json:"id"`
	BindingID        string            `json:"binding_id,omitempty"`
	RoleID           string            `json:"role_id,omitempty"`
	RoleName         string            `json:"role_name,omitempty"`
	SubjectType      authz.SubjectType `json:"subject_type"`
	SubjectID        string            `json:"subject_id"`
	SubjectName      string            `json:"subject_name,omitempty"`
	ViaGroupID       string            `json:"via_group_id,omitempty"`
	ScopeID          string            `json:"scope_id"`
	ScopeName        string            `json:"scope_name,omitempty"`
	InheritedScope   bool              `json:"inherited_scope,omitempty"`
	InheritedSubject bool              `json:"inherited_subject,omitempty"`
}

// EffectiveEntry reports the final effect and attribution sources for one permission.
type EffectiveEntry struct {
	Code              string            `json:"code"`
	Effect            authz.Effect      `json:"effect"`
	Sources           []EffectiveSource `json:"sources"`
	ClippedByBoundary bool              `json:"clipped_by_boundary,omitempty"`
}

// EffectiveAttributionReport bundles allowed permission codes with per-permission attribution.
type EffectiveAttributionReport struct {
	Permissions []string         `json:"permissions"`
	Entries     []EffectiveEntry `json:"entries"`
}

// EffectiveAttributionOnSnapshot evaluates all perms for req on a single committed snapshot,
// returning allowed permission codes plus binding and resource-grant attribution and boundary-clipping info.
func (e *Engine) EffectiveAttributionOnSnapshot(
	ctx context.Context,
	tx storage.Store,
	req authz.PolicyRequest,
	perms []authz.Permission,
) (EffectiveAttributionReport, error) {
	report := EffectiveAttributionReport{
		Permissions: []string{},
		Entries:     []EffectiveEntry{},
	}
	snap, err := e.loadSnapshot(ctx, tx, true)
	if err != nil {
		return report, err
	}
	now := req.Now
	if now.IsZero() {
		now = e.nowTime()
	}
	realmObj, ok := snap.realms[req.Principal.RealmID]
	if !ok || !realmObj.Enabled {
		return report, nil
	}
	acc, found, err := loadAccountCached(ctx, tx, realmObj.ID, req.Principal.AccountID, nil)
	if err != nil {
		return report, err
	}
	if !found || !domainid.EvaluateAccountAvailability(acc, now).Available {
		return report, nil
	}
	targetScopeID := req.Target.ScopeID
	if targetScopeID == "" {
		targetScopeID = authz.RootScopeID
	}
	ancestors, ok := snap.resolveAncestors(targetScopeID)
	if !ok {
		return report, nil
	}
	targetNode := ancestors[len(ancestors)-1]
	rootNode, ok := snap.scopesByID[realmObj.RootScopeID]
	if !ok || !scope.IsWithinSubtree(targetNode.Path, rootNode.Path) {
		return report, nil
	}
	if !realmObj.System && snap.realmBoundaryErr[realmObj.ID] != nil {
		return report, nil
	}
	if req.Principal.CredentialKind == domainid.AuthenticatedClientCredentials &&
		(req.Principal.Ceiling == nil || !req.Principal.Ceiling.ExactScope) {
		return report, nil
	}
	if c := req.Principal.Ceiling; c != nil && !snap.credentialScopeAllows(c, targetNode) {
		return report, nil
	}

	evalCtx := lazyEvalContext{
		account: acc,
		node:    targetNode,
		res:     req.Target.Resource,
		env:     req.Env,
		now:     now,
	}
	groupSet := snap.expandAccountGroupSet(realmObj.ID, acc.ID)
	candidates := snap.subjectBindings(realmObj.ID, acc.ID, groupSet)

	// Pre-filter candidate bindings that apply to any ancestor of targetNode.
	type activeBinding struct {
		binding        *authz.PolicyBinding
		node           authz.ScopeNode
		role           compiledRole
		inheritedScope bool
		viaGroup       bool
	}
	active := make([]activeBinding, 0, len(candidates))
	for i := range ancestors {
		node := ancestors[i]
		for _, idx := range candidates {
			b := &snap.allBindings[idx]
			role, ok := snap.activeBindingRole(b, &node, targetNode.ID, realmObj, now, nil)
			if !ok {
				continue
			}
			active = append(active, activeBinding{
				binding:        b,
				node:           node,
				role:           role,
				inheritedScope: node.ID != targetNode.ID,
				viaGroup:       b.SubjectType == authz.SubjectTypeGroup,
			})
		}
	}

	// Scope-only attribution has no resource grants. For a concrete resource,
	// load its grants once for all permissions, from the very same snapshot.
	var grants []authz.ResourceGrant
	if resource := req.Target.Resource; resource != nil {
		grants, err = tx.ListGrantsForResource(ctx, realmObj.ID, targetNode.ID, resource.Type, resource.ID)
		if err != nil {
			return EffectiveAttributionReport{}, err
		}
	}

	for _, p := range perms {
		if err := ctx.Err(); err != nil {
			return EffectiveAttributionReport{}, err
		}
		code := p.Code
		if !realmObj.System && domain.IsPlatformReservedWith(code, snap.reservedResourcePrefixes) {
			continue
		}
		if c := req.Principal.Ceiling; c != nil && !MatchAnyPattern(c.Permissions, code) {
			continue
		}
		clipped := !MatchAnyPattern(realmObj.Boundary, code)
		if !clipped {
			for i := range ancestors {
				if len(ancestors[i].Boundary) > 0 && !MatchAnyPattern(ancestors[i].Boundary, code) {
					clipped = true
					break
				}
			}
		}

		var allowSources, denySources []EffectiveSource
		for _, ab := range active {
			res := evaluateRoleChain(snap, nil, ab.role.raw.ID, ab.node.Path, realmObj.System, realmObj.ID, code, &evalCtx, false)
			if res.effect == "" {
				continue
			}
			matchedRoleName := ab.role.raw.Name
			if matchedRole, ok := snap.rolesByID[res.roleID]; ok {
				matchedRoleName = matchedRole.raw.Name
			}
			src := EffectiveSource{
				Kind:             "binding",
				ID:               ab.binding.ID,
				BindingID:        ab.binding.ID,
				RoleID:           res.roleID,
				RoleName:         matchedRoleName,
				SubjectType:      ab.binding.SubjectType,
				SubjectID:        ab.binding.SubjectID,
				ScopeID:          ab.node.ID,
				ScopeName:        ab.node.Name,
				InheritedScope:   ab.inheritedScope,
				InheritedSubject: ab.viaGroup,
			}
			if ab.viaGroup {
				src.ViaGroupID = ab.binding.SubjectID
			}
			if res.effect == authz.EffectDeny {
				denySources = append(denySources, src)
			} else if res.effect == authz.EffectAllow {
				allowSources = append(allowSources, src)
			}
		}

		for i := range grants {
			g := &grants[i]
			effect, _ := resourceGrantEffect(g, acc.ID, groupSet, code, now, req.Target.ConstraintTarget, e.lookupConstraint)
			if effect != authz.EffectAllow && effect != authz.EffectDeny {
				continue
			}
			src := EffectiveSource{Kind: "grant", ID: g.ID, SubjectType: g.SubjectType, SubjectID: g.SubjectID, ScopeID: targetNode.ID, ScopeName: targetNode.Name}
			if g.SubjectType == authz.SubjectTypeGroup {
				src.InheritedSubject = true
				src.ViaGroupID = g.SubjectID
			}
			if effect == authz.EffectDeny {
				denySources = append(denySources, src)
			} else {
				allowSources = append(allowSources, src)
			}
		}

		if len(denySources) > 0 {
			report.Entries = append(report.Entries, EffectiveEntry{
				Code:    code,
				Effect:  authz.EffectDeny,
				Sources: denySources,
			})
			continue
		}
		if len(allowSources) > 0 {
			if clipped {
				report.Entries = append(report.Entries, EffectiveEntry{
					Code:              code,
					Effect:            authz.EffectDeny,
					Sources:           allowSources,
					ClippedByBoundary: true,
				})
				continue
			}
			report.Permissions = append(report.Permissions, code)
			report.Entries = append(report.Entries, EffectiveEntry{
				Code:    code,
				Effect:  authz.EffectAllow,
				Sources: allowSources,
			})
		}
	}
	return report, nil
}
