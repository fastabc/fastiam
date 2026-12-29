package policy

import (
	"context"
	"slices"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
)

// DryRunImpact describes how a proposed role update would change permissions for an affected account.
type DryRunImpact struct {
	AccountID string   `json:"account_id"`
	RealmID   string   `json:"realm_id"`
	ScopeID   string   `json:"scope_id"`
	Gained    []string `json:"gained,omitempty"`
	Lost      []string `json:"lost,omitempty"`
}

// RoleDryRunReport counts distinct active (account, scope) evaluations, not
// changed permissions. Truncated requires an additional, unevaluated pair.
type RoleDryRunReport struct {
	Impacts      []DryRunImpact
	SampledCount int
	Truncated    bool
}

// DryRunRoleReport compares registered permissions on one snapshot at one
// instant. It does not simulate future bindings, resource data or client claims.
func (e *Engine) DryRunRoleReport(ctx context.Context, proposed authz.PolicyRole, maxSamples int) (RoleDryRunReport, error) {
	var report RoleDryRunReport
	err := e.store.WithSnapshot(ctx, func(tx storage.Store) error {
		var err error
		report, err = e.DryRunRoleReportOnSnapshot(ctx, tx, proposed, maxSamples)
		return err
	})
	return report, err
}

// DryRunRoleReportOnSnapshot shares the caller's read-only snapshot so the
// authorization check and simulation observe the same policy revision.
func (e *Engine) DryRunRoleReportOnSnapshot(ctx context.Context, tx storage.Store, proposed authz.PolicyRole, maxSamples int) (RoleDryRunReport, error) {
	if maxSamples <= 0 {
		maxSamples = 50
	}
	var report RoleDryRunReport
	err := func() error {
		snap, err := e.loadSnapshot(ctx, tx, true)
		if err != nil {
			return err
		}
		existing, ok := snap.rolesByID[proposed.ID]
		if !ok || proposed.ID == "" {
			// New role drafts have no assignments to simulate.
			return nil
		}
		if proposed.RealmID == "" || existing.raw.RealmID != proposed.RealmID || existing.raw.SystemRealmOnly != proposed.SystemRealmOnly {
			return domain.ErrNotFound
		}
		rm, ok := snap.realms[proposed.RealmID]
		if !ok || rm.System != proposed.SystemRealmOnly {
			return ErrRealmMismatch
		}
		if !rm.Enabled {
			return ErrRealmDisabled
		}
		if proposed.ScopeID == "" {
			proposed.ScopeID = existing.raw.ScopeID
		}
		if proposed.ScopeID != existing.raw.ScopeID {
			return ErrRoleScopeImmutable
		}
		if proposed.AllowedScopeKinds == nil {
			proposed.AllowedScopeKinds = existing.raw.AllowedScopeKinds
		}
		if err := ValidateRoleInheritance(ctx, tx, proposed); err != nil {
			return err
		}
		if err := e.registry.ValidateRoleForRealm(proposed); err != nil {
			return err
		}
		override := compileRole(proposed)
		if override.condErr != nil {
			return ErrInvalidCondition
		}
		overrides := map[string]compiledRole{proposed.ID: override}
		perms := e.registry.List(rm.System)
		now := e.nowTime()
		accounts := make(map[accountCacheKey]*domainid.Account)
		samples, err := snap.dryRunSamples(ctx, tx, rm, proposed.ID, now, maxSamples, accounts)
		if err != nil {
			return err
		}
		if len(samples) > maxSamples {
			report.Truncated = true
			samples = samples[:maxSamples]
		}
		report.SampledCount = len(samples)
		for _, sample := range samples {
			id, scopeID := sample.accountID, sample.scopeID
			impact := DryRunImpact{AccountID: id, RealmID: rm.ID, ScopeID: scopeID}
			req := authz.PolicyRequest{Principal: domainid.Principal{RealmID: rm.ID, AccountID: id}, Target: authz.EvalTarget{ScopeID: scopeID}, Now: now}
			for _, p := range perms {
				if err := ctx.Err(); err != nil {
					return err
				}
				req.Permission = p.Code
				before, err := e.evaluateWithSnapshot(ctx, tx, snap, req, nil, accounts, false, false)
				if err != nil {
					return err
				}
				after, err := e.evaluateWithSnapshot(ctx, tx, snap, req, overrides, accounts, false, false)
				if err != nil {
					return err
				}
				if !before.Allowed && after.Allowed {
					impact.Gained = append(impact.Gained, p.Code)
				} else if before.Allowed && !after.Allowed {
					impact.Lost = append(impact.Lost, p.Code)
				}
			}
			if len(impact.Gained) > 0 || len(impact.Lost) > 0 {
				report.Impacts = append(report.Impacts, impact)
			}
		}
		return nil
	}()
	if err != nil {
		return RoleDryRunReport{}, err
	}
	return report, nil
}

type dryRunSample struct{ accountID, scopeID string }

// dryRunSamples returns at most limit+1 unique pairs in stable order. The
// lookahead distinguishes an exact fit from an incomplete set with no changes.
func (snap *policySnapshot) dryRunSamples(ctx context.Context, tx storage.Store, rm domainid.Realm, roleID string, now time.Time, limit int, accounts map[accountCacheKey]*domainid.Account) ([]dryRunSample, error) {
	var samples []dryRunSample
	seen := make(map[dryRunSample]bool)
	expanded := make(map[dryRunSample]bool)
	affected := snap.derivedRoles(roleID, rm)
	scopeChildren := snap.childrenByParent
	// Build only for relevant groups. Reuse the evaluator's membership
	// expansion, including parent groups, realm checks and cycle handling.
	groupAccounts := map[string][]string{}
	for _, b := range snap.allBindings {
		if b.RealmID == rm.ID && affected[b.RoleID] && b.SubjectType == authz.SubjectTypeGroup && isTimeActive(now, b.StartsAt, b.ExpiresAt) {
			groupAccounts[b.SubjectID] = nil
		}
	}
	if len(groupAccounts) != 0 {
		for id := range snap.accountGroups[rm.ID] {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			for _, group := range snap.expandAccountGroups(rm.ID, id) {
				if _, ok := groupAccounts[group]; ok {
					groupAccounts[group] = append(groupAccounts[group], id)
				}
			}
		}
		for _, ids := range groupAccounts {
			slices.Sort(ids)
		}
	}
	for _, b := range snap.allBindings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if b.RealmID != rm.ID || !affected[b.RoleID] || !isTimeActive(now, b.StartsAt, b.ExpiresAt) {
			continue
		}
		node, ok := snap.scopesByID[b.ScopeID]
		if !ok || !scope.IsWithinSubtree(node.Path, snap.scopesByID[rm.RootScopeID].Path) {
			continue
		}
		var ids []string
		switch b.SubjectType {
		case authz.SubjectTypeAccount:
			ids = []string{b.SubjectID}
		case authz.SubjectTypeGroup:
			ids = groupAccounts[b.SubjectID]
		}
		for _, id := range ids {
			acc, ok, err := loadAccountCached(ctx, tx, rm.ID, id, accounts)
			if err != nil {
				return nil, err
			}
			if !ok || !domainid.EvaluateAccountAvailability(acc, now).Available {
				continue
			}
			queue := []string{b.ScopeID}
			for len(queue) != 0 {
				scopeID := queue[0]
				queue = queue[1:]
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				key := dryRunSample{id, scopeID}
				// A prior, non-inheritable binding may have sampled the node
				// without visiting its children. Track traversal separately.
				if b.Inheritable && !expanded[key] {
					expanded[key] = true
					queue = append(queue, scopeChildren[scopeID]...)
				}
				if seen[key] {
					continue
				}
				seen[key] = true
				samples = append(samples, key)
				if len(samples) > limit {
					return samples, nil
				}
			}
		}
	}
	return samples, nil
}

func (snap *policySnapshot) derivedRoles(root string, rm domainid.Realm) map[string]bool {
	children := map[string][]string{}
	for id, role := range snap.rolesByID {
		if role.raw.RealmID == rm.ID && role.raw.SystemRealmOnly == rm.System && role.raw.InheritsFrom != "" {
			children[role.raw.InheritsFrom] = append(children[role.raw.InheritsFrom], id)
		}
	}
	found := map[string]bool{root: true}
	queue := []string{root}
	for len(queue) != 0 {
		id := queue[0]
		queue = queue[1:]
		for _, child := range children[id] {
			if !found[child] {
				found[child] = true
				queue = append(queue, child)
			}
		}
	}
	return found
}
