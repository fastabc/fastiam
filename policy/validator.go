package policy

import (
	"context"
	"errors"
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

var (
	ErrPrivilegeEscalation = errors.New("policy: privilege escalation denied")
	ErrRoleCycle           = errors.New("policy: role inheritance cycle detected")
	ErrSystemRoleImmutable = errors.New("policy: built-in system role cannot be modified")
	ErrRoleScopeImmutable  = errors.New("policy: existing role scope cannot be changed")
	ErrInvalidCondition    = errors.New("policy: invalid ABAC condition")
	ErrRealmMismatch       = errors.New("policy: role is not compatible with target realm")
	ErrRealmDisabled       = errors.New("policy: target realm is disabled")
	ErrScopeKindDisallowed = errors.New("policy: role cannot be bound to this scope node kind")
	ErrOutsideRealmScope   = errors.New("policy: target scope is outside realm root scope")
	ErrOutsideRoleScope    = errors.New("policy: target scope is outside role definition scope")
	ErrInvalidPolicyWrite  = errors.New("policy: invalid policy write input")
)

// ValidateRoleInheritance ensures creating or updating candidate does not create a cycle,
// references an existing parent role with matching SystemOnly isolation, and sits inside the parent's scope subtree.
func ValidateRoleInheritance(ctx context.Context, tx storage.Store, candidate authz.PolicyRole) error {
	if candidate.InheritsFrom == "" {
		return nil
	}
	if candidate.InheritsFrom == candidate.ID {
		return ErrRoleCycle
	}
	all, err := tx.ListRoles(ctx, storage.RoleFilter{})
	if err != nil {
		return err
	}
	roles := make(map[string]authz.PolicyRole, len(all)+1)
	for _, r := range all {
		roles[r.ID] = r
	}
	roles[candidate.ID] = candidate

	candScope, err := tx.GetScopeNode(ctx, candidate.ScopeID)
	if err != nil {
		return err
	}
	return validateRoleInheritanceWithMap(ctx, tx, candidate, roles, candScope, map[string]authz.ScopeNode{candScope.ID: candScope})
}

func validateRoleInheritanceWithMap(
	ctx context.Context,
	tx storage.Store,
	candidate authz.PolicyRole,
	roles map[string]authz.PolicyRole,
	candScope authz.ScopeNode,
	scopeCache map[string]authz.ScopeNode,
) error {
	if candidate.InheritsFrom == "" {
		return nil
	}
	if candidate.InheritsFrom == candidate.ID {
		return ErrRoleCycle
	}
	visited := map[string]bool{candidate.ID: true}
	cur := candidate.InheritsFrom
	for cur != "" {
		if visited[cur] {
			return ErrRoleCycle
		}
		visited[cur] = true
		next, ok := roles[cur]
		if !ok {
			return fmt.Errorf("%w: parent role %q not found", ErrInvalidPolicyWrite, cur)
		}
		if next.SystemRealmOnly != candidate.SystemRealmOnly || (next.RealmID != "" && next.RealmID != candidate.RealmID) {
			return ErrRealmMismatch
		}
		parentScope, cached := scopeCache[next.ScopeID]
		if !cached {
			var err error
			parentScope, err = tx.GetScopeNode(ctx, next.ScopeID)
			if err != nil {
				return err
			}
			scopeCache[next.ScopeID] = parentScope
		}
		if !scope.IsWithinSubtree(candScope.Path, parentScope.Path) {
			return ErrOutsideRoleScope
		}
		cur = next.InheritsFrom
	}
	return nil
}

// ValidateRoleWrite enforces all write-path guards for creating or updating a PolicyRole:
// system-role immutability, immutable ScopeID, strict ABAC condition parsing, realm compatibility,
// inheritance acyclicity, and strict Anti-Escalation.
func (e *Engine) ValidateRoleWrite(
	ctx context.Context,
	tx storage.Store,
	actor domainid.Principal,
	candidate authz.PolicyRole,
) error {
	if candidate.ID == "" || candidate.ScopeID == "" {
		return fmt.Errorf("%w: role id and scope_id are required", ErrInvalidPolicyWrite)
	}
	for pat, eff := range candidate.Rules {
		if err := domain.ValidatePermissionRule(pat); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidPolicyWrite, err)
		}
		u := authz.Effect(strings.ToUpper(strings.TrimSpace(string(eff))))
		if !u.Valid() {
			return fmt.Errorf("%w: invalid rule effect %q for %q", ErrInvalidPolicyWrite, eff, pat)
		}
	}
	if candidate.BuiltIn {
		return ErrSystemRoleImmutable
	}
	if existing, err := tx.GetRole(ctx, candidate.ID); err == nil {
		if existing.BuiltIn {
			return ErrSystemRoleImmutable
		}
		if existing.RealmID != candidate.RealmID || existing.SystemRealmOnly != candidate.SystemRealmOnly {
			return ErrRealmMismatch
		}
		if existing.ScopeID != candidate.ScopeID {
			return ErrRoleScopeImmutable
		}
	} else if !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	roleScope, err := tx.GetScopeNode(ctx, candidate.ScopeID)
	if err != nil {
		return err
	}
	if _, err := ParseCondition(candidate.ConditionJSON); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidCondition, err)
	}
	if err := e.registry.ValidateRoleForRealm(candidate); err != nil {
		return err
	}
	allRoles, err := tx.ListRoles(ctx, storage.RoleFilter{})
	if err != nil {
		return err
	}
	roles := make(map[string]authz.PolicyRole, len(allRoles)+1)
	for _, r := range allRoles {
		roles[r.ID] = r
	}
	roles[candidate.ID] = candidate
	scopeCache := map[string]authz.ScopeNode{roleScope.ID: roleScope}
	if err := validateRoleInheritanceWithMap(ctx, tx, candidate, roles, roleScope, scopeCache); err != nil {
		return err
	}
	allowPatterns := collectCandidateAllowPatternsFromMap(candidate, roles)
	if !candidate.SystemRealmOnly {
		for _, pat := range allowPatterns {
			if e.registry.IsPlatformReserved(pat) {
				return domain.ErrPlatformReservedPermission
			}
		}
	}
	if candidate.RealmID != "" {
		rm, err := tx.GetRealm(ctx, candidate.RealmID)
		if err != nil {
			return err
		}
		if !rm.Enabled {
			return ErrRealmDisabled
		}
		if rm.System != candidate.SystemRealmOnly {
			return ErrRealmMismatch
		}
		realmRoot, err := tx.GetScopeNode(ctx, rm.RootScopeID)
		if err != nil {
			return err
		}
		if !scope.IsWithinSubtree(roleScope.Path, realmRoot.Path) {
			return ErrOutsideRealmScope
		}
		if !rm.System {
			for _, pat := range allowPatterns {
				if !PatternCoversAny(rm.Boundary, pat) {
					return domain.ErrPlatformReservedPermission
				}
			}
		}
	}
	return e.CheckAntiEscalationStrict(ctx, tx, actor, candidate.ScopeID, allowPatterns)
}

// ValidateBindingWrite enforces realm enabled status, role/realm compatibility, role.ScopeID subtree
// containment, AllowedScopeKinds, realm RootScopeID & Boundary, and strict Anti-Escalation.
func (e *Engine) ValidateBindingWrite(
	ctx context.Context,
	tx storage.Store,
	actor domainid.Principal,
	binding authz.PolicyBinding,
) error {
	if binding.RealmID == "" || binding.RoleID == "" || binding.ScopeID == "" || binding.SubjectID == "" {
		return fmt.Errorf("%w: missing required policy binding field", ErrInvalidPolicyWrite)
	}
	if binding.SubjectType != authz.SubjectTypeAccount && binding.SubjectType != authz.SubjectTypeGroup {
		return fmt.Errorf("%w: invalid subject type %q", ErrInvalidPolicyWrite, binding.SubjectType)
	}
	if binding.StartsAt != nil && binding.ExpiresAt != nil && binding.ExpiresAt.Before(*binding.StartsAt) {
		return fmt.Errorf("%w: binding expires_at before starts_at", ErrInvalidPolicyWrite)
	}
	realmObj, err := tx.GetRealm(ctx, binding.RealmID)
	if err != nil {
		return err
	}
	if !realmObj.Enabled {
		return ErrRealmDisabled
	}
	role, err := tx.GetRole(ctx, binding.RoleID)
	if err != nil {
		return err
	}
	if role.SystemRealmOnly != realmObj.System {
		return ErrRealmMismatch
	}
	if role.RealmID != "" && role.RealmID != realmObj.ID {
		return ErrRealmMismatch
	}
	targetNode, err := tx.GetScopeNode(ctx, binding.ScopeID)
	if err != nil {
		return err
	}
	roleScope, err := tx.GetScopeNode(ctx, role.ScopeID)
	if err != nil {
		return err
	}
	if !scope.IsWithinSubtree(targetNode.Path, roleScope.Path) {
		return ErrOutsideRoleScope
	}
	if len(role.AllowedScopeKinds) > 0 && !slices.Contains(role.AllowedScopeKinds, targetNode.Kind) {
		return ErrScopeKindDisallowed
	}
	realmRoot, err := tx.GetScopeNode(ctx, realmObj.RootScopeID)
	if err != nil {
		return err
	}
	if !scope.IsWithinSubtree(targetNode.Path, realmRoot.Path) {
		return ErrOutsideRealmScope
	}

	allowPatterns, err := collectCandidateAllowPatterns(ctx, tx, role)
	if err != nil {
		return err
	}
	if !realmObj.System {
		if err := e.registry.ValidateBusinessBoundary(realmObj.Boundary); err != nil {
			return err
		}
		for _, pat := range allowPatterns {
			if e.registry.IsPlatformReserved(pat) || !PatternCoversAny(realmObj.Boundary, pat) {
				return domain.ErrPlatformReservedPermission
			}
		}
	}
	return e.CheckAntiEscalationStrict(ctx, tx, actor, binding.ScopeID, allowPatterns)
}

// ValidateGrantWrite enforces realm RootScopeID & Boundary and strict Anti-Escalation for virtual-leaf ResourceGrants.
func (e *Engine) ValidateGrantWrite(
	ctx context.Context,
	tx storage.Store,
	actor domainid.Principal,
	grant authz.ResourceGrant,
) error {
	if grant.ScopeID == "" || grant.RealmID == "" || grant.SubjectID == "" || grant.ResourceType == "" || grant.ResourceID == "" || grant.Action == "" {
		return fmt.Errorf("%w: missing required resource grant field", ErrInvalidPolicyWrite)
	}
	if grant.SubjectType != authz.SubjectTypeAccount && grant.SubjectType != authz.SubjectTypeGroup {
		return fmt.Errorf("%w: invalid subject type %q", ErrInvalidPolicyWrite, grant.SubjectType)
	}
	if err := domain.ValidatePermissionRule(grant.Action); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPolicyWrite, err)
	}
	if grant.StartsAt != nil && grant.ExpiresAt != nil && grant.ExpiresAt.Before(*grant.StartsAt) {
		return fmt.Errorf("%w: grant expires_at before starts_at", ErrInvalidPolicyWrite)
	}
	eff := authz.Effect(strings.ToUpper(strings.TrimSpace(string(grant.Effect))))
	if !eff.Valid() {
		return fmt.Errorf("%w: invalid grant effect %q", ErrInvalidPolicyWrite, grant.Effect)
	}
	if len(grant.ConstraintJSON) > 0 {
		if _, err := parseConstraint(e.lookupConstraint(grant.ResourceType), grant.ResourceType, []string{grant.Action}, grant.ConstraintJSON); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidPolicyWrite, err)
		}
	}
	realmObj, err := tx.GetRealm(ctx, grant.RealmID)
	if err != nil {
		return err
	}
	if !realmObj.Enabled {
		return ErrRealmDisabled
	}
	targetNode, err := tx.GetScopeNode(ctx, grant.ScopeID)
	if err != nil {
		return err
	}
	realmRoot, err := tx.GetScopeNode(ctx, realmObj.RootScopeID)
	if err != nil {
		return err
	}
	if !scope.IsWithinSubtree(targetNode.Path, realmRoot.Path) {
		return ErrOutsideRealmScope
	}
	if !realmObj.System {
		if err := e.registry.ValidateBusinessBoundary(realmObj.Boundary); err != nil {
			return err
		}
		if e.registry.IsPlatformReserved(grant.Action) || !PatternCoversAny(realmObj.Boundary, grant.Action) {
			return domain.ErrPlatformReservedPermission
		}
	}
	if eff != authz.EffectAllow {
		return nil
	}
	return e.CheckAntiEscalationStrict(ctx, tx, actor, grant.ScopeID, []string{grant.Action})
}

// CheckAntiEscalationStrict verifies that actor holds every permission pattern being delegated at scopeID.
// An empty actor is ALWAYS rejected (fail-closed; never bypasses anti-escalation via zero Principal).
// Wildcard patterns ("*", "mod:*") require the actor to directly hold a covering wildcard rule on scopeID,
// closing the finite-permission-enumeration escape.
func (e *Engine) CheckAntiEscalationStrict(
	ctx context.Context,
	tx storage.Store,
	actor domainid.Principal,
	scopeID string,
	patterns []string,
) error {
	if actor.AccountID == "" || actor.RealmID == "" {
		return fmt.Errorf("%w: missing actor identity", ErrPrivilegeEscalation)
	}
	if len(patterns) == 0 {
		return nil
	}
	var baseVer int64
	if p, ok := tx.(SnapshotBaseVersionProvider); ok {
		baseVer = p.PolicySnapshotBaseVersion()
	}
	snap, err := e.loadSnapshotForTx(ctx, tx, baseVer)
	if err != nil {
		return err
	}
	now := e.nowTime()
	accountCache := make(map[accountCacheKey]*domainid.Account, 1)

	for _, pat := range patterns {
		if strings.Contains(pat, "*") {
			if err := e.actorCoversWildcard(ctx, tx, snap, actor, scopeID, pat, now, accountCache); err != nil {
				return err
			}
			continue
		}
		dec, err := e.evaluateWithSnapshot(ctx, tx, snap, authz.PolicyRequest{
			Principal:  actor,
			Target:     authz.EvalTarget{ScopeID: scopeID},
			Permission: pat,
			Now:        now,
		}, nil, accountCache, false, false)
		if err != nil {
			return err
		}
		if !dec.Allowed {
			return fmt.Errorf("%w: actor lacks %s at %s", ErrPrivilegeEscalation, pat, scopeID)
		}
	}
	return nil
}

func (e *Engine) actorCoversWildcard(
	ctx context.Context,
	tx storage.Store,
	snap *policySnapshot,
	actor domainid.Principal,
	scopeID, targetPattern string,
	now time.Time,
	accountCache map[accountCacheKey]*domainid.Account,
) error {
	realmObj, ok := snap.realms[actor.RealmID]
	if !ok || !realmObj.Enabled {
		return fmt.Errorf("%w: actor realm %q unavailable", ErrPrivilegeEscalation, actor.RealmID)
	}
	account, found, err := loadAccountCached(ctx, tx, realmObj.ID, actor.AccountID, accountCache)
	if err != nil {
		return err
	}
	if !found || !domainid.EvaluateAccountAvailability(account, now).Available {
		return fmt.Errorf("%w: actor account inactive", ErrPrivilegeEscalation)
	}
	ancestors, ok := snap.resolveAncestors(scopeID)
	if !ok {
		return fmt.Errorf("%w: scope %q not found", ErrPrivilegeEscalation, scopeID)
	}
	targetNode := ancestors[len(ancestors)-1]

	realmRoot, ok := snap.scopesByID[realmObj.RootScopeID]
	if !ok || !scope.IsWithinSubtree(targetNode.Path, realmRoot.Path) {
		return fmt.Errorf("%w: scope %q outside actor realm root", ErrPrivilegeEscalation, scopeID)
	}
	if !realmObj.System {
		if err := snap.realmBoundaryErr[realmObj.ID]; err != nil {
			return fmt.Errorf("%w: actor realm boundary invalid: %v", ErrPrivilegeEscalation, err)
		}
		if domain.IsPlatformReservedWith(targetPattern, snap.reservedResourcePrefixes) {
			return fmt.Errorf("%w: pattern %q touches platform-reserved namespace", ErrPrivilegeEscalation, targetPattern)
		}
		if !PatternCoversAny(realmObj.Boundary, targetPattern) {
			return fmt.Errorf("%w: actor realm boundary does not cover %s", ErrPrivilegeEscalation, targetPattern)
		}
	}
	if actor.CredentialKind == domainid.AuthenticatedClientCredentials &&
		(actor.Ceiling == nil || !actor.Ceiling.ExactScope) {
		return fmt.Errorf("%w: machine credential requires an exact ceiling", ErrPrivilegeEscalation)
	}
	if actor.Ceiling != nil {
		if !snap.credentialScopeAllows(actor.Ceiling, targetNode) {
			return fmt.Errorf("%w: scope %q outside actor credential ceiling", ErrPrivilegeEscalation, scopeID)
		}
		if !PatternCoversAny(actor.Ceiling.Permissions, targetPattern) {
			return fmt.Errorf("%w: actor credential ceiling does not cover %s", ErrPrivilegeEscalation, targetPattern)
		}
	}
	for _, node := range ancestors {
		if len(node.Boundary) > 0 && !PatternCoversAny(node.Boundary, targetPattern) {
			return fmt.Errorf("%w: scope %q boundary does not cover %s", ErrPrivilegeEscalation, node.ID, targetPattern)
		}
	}

	evalCtx := lazyEvalContext{
		account: account,
		node:    targetNode,
		now:     now,
	}
	groupSet := snap.expandAccountGroupSet(realmObj.ID, account.ID)

	covered := false
	candidates := snap.subjectBindings(realmObj.ID, account.ID, groupSet)
	for _, node := range ancestors {
		for _, idx := range candidates {
			b := &snap.allBindings[idx]
			if b.ScopeID != node.ID || (node.ID != targetNode.ID && !b.Inheritable) {
				continue
			}
			if !isTimeActive(now, b.StartsAt, b.ExpiresAt) {
				continue
			}
			role, exists := snap.rolesByID[b.RoleID]
			if !exists || role.raw.SystemRealmOnly != realmObj.System || (role.raw.RealmID != "" && role.raw.RealmID != realmObj.ID) {
				continue
			}
			roleScope, rsOK := snap.scopesByID[role.raw.ScopeID]
			if !rsOK || !scope.IsWithinSubtree(node.Path, roleScope.Path) {
				continue
			}
			if len(role.raw.AllowedScopeKinds) > 0 && !slices.Contains(role.raw.AllowedScopeKinds, node.Kind) {
				continue
			}
			var denyErr error
			snap.walkRoleChain(nil, role.raw.ID, node.Path, realmObj.System, realmObj.ID, func(cr compiledRole) bool {
				if cr.condErr != nil {
					for pat, eff := range cr.raw.Rules {
						if strings.EqualFold(string(eff), string(authz.EffectDeny)) && PatternsOverlap(pat, targetPattern) {
							denyErr = fmt.Errorf("%w: actor has overlapping fail-closed DENY for %s", ErrPrivilegeEscalation, targetPattern)
							return false
						}
					}
					return true
				}
				if cr.condition != nil {
					if !cr.condition.matches(evalCtx.get()) {
						return true
					}
				}
				for _, r := range cr.rules {
					if r.isDeny {
						if PatternsOverlap(r.pattern, targetPattern) {
							denyErr = fmt.Errorf("%w: actor has overlapping DENY %s for %s", ErrPrivilegeEscalation, r.pattern, targetPattern)
							return false
						}
					} else if r.isAllow {
						if PatternCovers(r.pattern, targetPattern) {
							covered = true
						}
					}
				}
				return true
			})
			if denyErr != nil {
				return denyErr
			}
		}
	}
	if !covered {
		return fmt.Errorf("%w: actor does not directly hold wildcard covering %s at %s", ErrPrivilegeEscalation, targetPattern, scopeID)
	}
	return nil
}

func collectCandidateAllowPatterns(ctx context.Context, tx storage.PolicyStore, candidate authz.PolicyRole) ([]string, error) {
	all, err := tx.ListRoles(ctx, storage.RoleFilter{})
	if err != nil {
		return nil, err
	}
	roles := make(map[string]authz.PolicyRole, len(all)+1)
	for _, r := range all {
		roles[r.ID] = r
	}
	roles[candidate.ID] = candidate
	return collectCandidateAllowPatternsFromMap(candidate, roles), nil
}

func collectCandidateAllowPatternsFromMap(candidate authz.PolicyRole, roles map[string]authz.PolicyRole) []string {
	visited := map[string]bool{}
	seen := map[string]bool{}
	var out []string
	cur := candidate.ID
	for cur != "" && !visited[cur] {
		visited[cur] = true
		r, ok := roles[cur]
		if !ok {
			break
		}
		for pat, eff := range r.Rules {
			if strings.EqualFold(string(eff), string(authz.EffectAllow)) && !seen[pat] {
				seen[pat] = true
				out = append(out, pat)
			}
		}
		cur = r.InheritsFrom
	}
	slices.Sort(out)
	return out
}
