package policy

import (
	"context"
	"slices"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
)

// EvalSession executes multiple policy checks for one principal inside a single
// compiled snapshot and one cached account availability read, without coupling
// policy to HTTP/UI discovery DTOs.
type EvalSession struct {
	ctx       context.Context
	tx        storage.Store
	engine    *Engine
	snap      *policySnapshot
	principal domainid.Principal
	now       time.Time
	accCache  map[accountCacheKey]*domainid.Account
	available bool
	allScopes bool
	scopeSet  map[string]struct{}
}

// Available reports whether the principal's account exists and is currently eligible.
func (s *EvalSession) Available() bool { return s != nil && s.available }

// AllScopes reports whether the principal holds an inheritable root ALLOW binding without a ceiling scope.
func (s *EvalSession) AllScopes() bool { return s != nil && s.allScopes }

// Store returns the repeatable-read snapshot store bound to this evaluation session.
func (s *EvalSession) Store() storage.Store {
	if s == nil {
		return nil
	}
	return s.tx
}

// CandidateScopeIDs returns the sorted candidate scope IDs when the session is scoped to a subset.
// It returns nil when unavailable, unrestricted (AllScopes), or when no candidate scopes exist.
func (s *EvalSession) CandidateScopeIDs() []string {
	if s == nil || !s.available || s.allScopes || len(s.scopeSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.scopeSet))
	for id := range s.scopeSet {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// HasCandidateScope reports whether scopeID may have at least one ALLOW binding for the principal.
func (s *EvalSession) HasCandidateScope(scopeID string) bool {
	if s == nil || !s.available {
		return false
	}
	if s.allScopes {
		return true
	}
	_, ok := s.scopeSet[scopeID]
	return ok
}

// Check evaluates permission at scopeID using the session's shared snapshot and account cache.
func (s *EvalSession) Check(scopeID, perm string) (bool, error) {
	if s == nil || !s.available {
		return false, nil
	}
	dec, err := s.engine.evaluateWithSnapshot(s.ctx, s.tx, s.snap, authz.PolicyRequest{
		Principal:  s.principal,
		Target:     authz.EvalTarget{ScopeID: scopeID},
		Permission: perm,
		Now:        s.now,
	}, nil, s.accCache, false, false)
	return dec.Allowed, err
}

func (cr compiledRole) hasAnyAllowRule(snap *policySnapshot, realmObj domainid.Realm) bool {
	visited := make(map[string]bool, 4)
	cur := cr
	for {
		if cur.raw.SystemRealmOnly != realmObj.System {
			return false
		}
		if cur.raw.RealmID != "" && cur.raw.RealmID != realmObj.ID {
			return false
		}
		for _, r := range cur.rules {
			if r.isAllow {
				return true
			}
		}
		if cur.raw.InheritsFrom == "" || visited[cur.raw.InheritsFrom] {
			return false
		}
		visited[cur.raw.InheritsFrom] = true
		next, ok := snap.rolesByID[cur.raw.InheritsFrom]
		if !ok {
			return false
		}
		cur = next
	}
}

func (s *policySnapshot) collectSubtree(rootID string, dst map[string]struct{}) {
	queue := []string{rootID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if _, seen := dst[cur]; seen {
			continue
		}
		dst[cur] = struct{}{}
		for _, child := range s.childrenByParent[cur] {
			if _, seen := dst[child]; !seen {
				queue = append(queue, child)
			}
		}
	}
}

func candidateScopesOnSnapshot(snap *policySnapshot, principal domainid.Principal, now time.Time) (bool, map[string]struct{}) {
	realmObj, ok := snap.realms[principal.RealmID]
	if !ok || !realmObj.Enabled || snap.realmBoundaryErr[realmObj.ID] != nil {
		return false, nil
	}
	realmRoot, hasRealmRoot := snap.scopesByID[realmObj.RootScopeID]
	if !realmObj.System && (realmObj.RootScopeID == "" || (!hasRealmRoot && realmObj.RootScopeID != authz.RootScopeID)) {
		return false, nil
	}
	if realmObj.RootScopeID != "" && realmObj.RootScopeID != authz.RootScopeID && !hasRealmRoot {
		return false, nil
	}
	bindings := snap.subjectBindings(realmObj.ID, principal.AccountID, snap.expandAccountGroupSet(realmObj.ID, principal.AccountID))
	if len(bindings) == 0 {
		return false, nil
	}

	if principal.CredentialKind == domainid.AuthenticatedClientCredentials &&
		(principal.Ceiling == nil || !principal.Ceiling.ExactScope || principal.Ceiling.ScopeID == "") {
		return false, nil
	}
	ceiling := principal.Ceiling
	hasScopeLimit := ceiling != nil && (ceiling.ScopeID != "" || ceiling.ExactScope)
	if hasScopeLimit {
		if _, exists := snap.scopesByID[ceiling.ScopeID]; !exists {
			return false, nil
		}
	}

	allScopes := false
	out := make(map[string]struct{})
	// Only fully traversed subtrees belong in out while expanding. An exact
	// grant can name the same node as a later overlapping inherited grant.
	var exact []string
	for _, idx := range bindings {
		b := &snap.allBindings[idx]
		if !isTimeActive(now, b.StartsAt, b.ExpiresAt) {
			continue
		}
		role, exists := snap.rolesByID[b.RoleID]
		if !exists || role.raw.SystemRealmOnly != realmObj.System {
			continue
		}
		if role.raw.RealmID != "" && role.raw.RealmID != realmObj.ID {
			continue
		}
		if !role.hasAnyAllowRule(snap, realmObj) {
			continue
		}
		if b.ScopeID == authz.RootScopeID && b.Inheritable && !hasScopeLimit && realmObj.RootScopeID == authz.RootScopeID {
			allScopes = true
			break
		}
		if b.ScopeID == authz.RootScopeID && b.Inheritable && hasRealmRoot && realmObj.RootScopeID != authz.RootScopeID {
			snap.collectSubtree(realmObj.RootScopeID, out)
			continue
		}
		if _, exists := snap.scopesByID[b.ScopeID]; !exists {
			continue
		}
		if b.Inheritable {
			snap.collectSubtree(b.ScopeID, out)
		} else {
			exact = append(exact, b.ScopeID)
		}
	}

	if allScopes {
		return true, nil
	}
	for _, id := range exact {
		out[id] = struct{}{}
	}
	if hasRealmRoot && realmObj.RootScopeID != authz.RootScopeID {
		for id := range out {
			n, exists := snap.scopesByID[id]
			if !exists || !scope.IsWithinSubtree(n.Path, realmRoot.Path) {
				delete(out, id)
			}
		}
	}
	if hasScopeLimit {
		for id := range out {
			n, exists := snap.scopesByID[id]
			if !exists || !snap.credentialScopeAllows(ceiling, n) {
				delete(out, id)
			}
		}
	}
	return false, out
}

// CandidateScopes computes the candidate scope IDs where principal may hold at least one ALLOW rule
// in O(subject bindings + matched subtrees) using the compiled policySnapshot inverted index.
func (e *Engine) CandidateScopes(ctx context.Context, principal domainid.Principal, now time.Time) (allScopes bool, scopeIDs map[string]struct{}, rev int64, err error) {
	if now.IsZero() {
		now = e.nowTime()
	}
	err = e.store.WithSnapshot(ctx, func(tx storage.Store) error {
		snap, loadErr := e.loadSnapshot(ctx, tx, true)
		if loadErr != nil {
			return loadErr
		}
		rev = snap.version
		acc, found, accErr := loadAccountCached(ctx, tx, principal.RealmID, principal.AccountID, nil)
		if accErr != nil {
			return accErr
		}
		if !found || !domainid.EvaluateAccountAvailability(acc, now).Available {
			return nil
		}
		allScopes, scopeIDs = candidateScopesOnSnapshot(snap, principal, now)
		return nil
	})
	if err != nil {
		return false, nil, 0, err
	}
	return allScopes, scopeIDs, rev, nil
}

// WithEvalSession opens one compiled policy snapshot and one account read for principal,
// passing a reusable EvalSession to fn, and returns the evaluated policy revision.
func (e *Engine) WithEvalSession(ctx context.Context, principal domainid.Principal, now time.Time, fn func(*EvalSession) error) (int64, error) {
	if now.IsZero() {
		now = e.nowTime()
	}
	var rev int64
	err := e.store.WithSnapshot(ctx, func(tx storage.Store) error {
		snap, loadErr := e.loadSnapshot(ctx, tx, true)
		if loadErr != nil {
			return loadErr
		}
		rev = snap.version
		accCache := make(map[accountCacheKey]*domainid.Account, 1)
		acc, found, accErr := loadAccountCached(ctx, tx, principal.RealmID, principal.AccountID, accCache)
		if accErr != nil {
			return accErr
		}
		sess := &EvalSession{
			ctx:       ctx,
			tx:        tx,
			engine:    e,
			snap:      snap,
			principal: principal,
			now:       now,
			accCache:  accCache,
		}
		if found && domainid.EvaluateAccountAvailability(acc, now).Available {
			sess.available = true
			sess.allScopes, sess.scopeSet = candidateScopesOnSnapshot(snap, principal, now)
		}
		return fn(sess)
	})
	return rev, err
}
