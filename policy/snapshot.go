package policy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
)

// SnapshotBaseVersionProvider may be implemented by a transaction store wrapper to indicate
// the committed PolicyVersion whose policy tables are still unmodified within the transaction.
// Returning <= 0 forces a direct transaction read (e.g. after policy writes inside the tx).
type SnapshotBaseVersionProvider interface {
	PolicySnapshotBaseVersion() int64
}

type compiledRule struct {
	pattern string
	isDeny  bool
	isAllow bool
}

type compiledRole struct {
	raw       authz.PolicyRole
	condition *Condition
	condErr   error
	rules     []compiledRule
}

func compileRole(r authz.PolicyRole) compiledRole {
	cond, err := ParseCondition(r.ConditionJSON)
	rules := make([]compiledRule, 0, len(r.Rules))
	for pat, eff := range r.Rules {
		switch authz.Effect(strings.ToUpper(string(eff))) {
		case authz.EffectDeny:
			rules = append(rules, compiledRule{pattern: pat, isDeny: true})
		case authz.EffectAllow:
			rules = append(rules, compiledRule{pattern: pat, isAllow: true})
		}
	}
	return compiledRole{
		raw:       r,
		condition: cond,
		condErr:   err,
		rules:     rules,
	}
}

func (cr compiledRole) matchesAnyRule(perm string) bool {
	for _, r := range cr.rules {
		if MatchPattern(r.pattern, perm) {
			return true
		}
	}
	return false
}

type subjectIndexKey struct {
	realmID     string
	subjectType authz.SubjectType
	subjectID   string
}

// policySnapshot is an immutable, revision-keyed compiled index of policy metadata.
// It is stored in an atomic.Pointer on Engine and replaced atomically whenever PolicyVersion advances.
type policySnapshot struct {
	version                  int64
	reservedVersion          uint64
	reservedResourcePrefixes []string
	realms                   map[string]domainid.Realm
	realmBoundaryErr         map[string]error
	scopesByID               map[string]authz.ScopeNode
	childrenByParent         map[string][]string
	ancestorsByID            map[string][]authz.ScopeNode
	rolesByID                map[string]compiledRole
	groupParents             map[string]map[string]string   // realmID -> groupID -> parentID
	accountGroups            map[string]map[string][]string // realmID -> accountID -> direct groupIDs
	bindingIdxBySubject      map[subjectIndexKey][]int      // ordinal into allBindings
	allBindings              []authz.PolicyBinding
}

const snapshotBuildTimeout = 5 * time.Second

type snapshotKey struct {
	version         int64
	reservedVersion uint64
}

type snapshotFlight struct {
	done  chan struct{}
	snap  *policySnapshot
	err   error
	retry bool // Leader's own request was canceled, not the build deadline.
}

func (e *Engine) loadSnapshot(ctx context.Context, st storage.Store, useCache bool) (*policySnapshot, error) {
	snap, _, err := e.loadSnapshotObserved(ctx, st, useCache)
	return snap, err
}

func (e *Engine) loadSnapshotObserved(ctx context.Context, st storage.Store, useCache bool) (*policySnapshot, string, error) {
	ver, err := st.PolicyVersion(ctx)
	if err != nil {
		if !useCache {
			return nil, "bypass", err
		}
		return nil, "miss", err
	}
	if !useCache {
		snap, err := e.compileSnapshot(ctx, st, ver)
		return snap, "bypass", err
	}
	if cur := e.cache.Load(); cur != nil && cur.version == ver && cur.reservedVersion == e.registry.reservedRev() {
		return cur, "hit", nil
	}
	snap, err := e.rebuildSnapshotCoalesced(ctx, st, ver)
	return snap, "miss", err
}

// rebuildSnapshotCoalesced shares a build only between readers that observed
// exactly the same policy and registry generations. A canceled
// leader releases its flight; a live peer can build on its own transaction.
// Do not open a second transaction here: the current one may hold the only
// available connection, and a new snapshot could have a different revision.
func (e *Engine) rebuildSnapshotCoalesced(ctx context.Context, st storage.Store, ver int64) (*policySnapshot, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		reservedVersion, prefixes := e.registry.reservedSnapshot()
		key := snapshotKey{version: ver, reservedVersion: reservedVersion}
		e.flightMu.Lock()
		if cur := e.cache.Load(); cur != nil && cur.version == ver && cur.reservedVersion == reservedVersion {
			e.flightMu.Unlock()
			return cur, nil
		}
		if f := e.inflight[key]; f != nil {
			e.flightMu.Unlock()
			select {
			case <-f.done:
				// The transaction's driver may wrap a canceled context as
				// another error. The leader normalizes it before closing done.
				if f.retry {
					continue
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return f.snap, f.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if e.inflight == nil {
			e.inflight = make(map[snapshotKey]*snapshotFlight)
		}
		f := &snapshotFlight{done: make(chan struct{})}
		e.inflight[key] = f
		e.flightMu.Unlock()

		func() {
			defer func() {
				e.flightMu.Lock()
				if f.err == nil && f.snap != nil {
					if cur := e.cache.Load(); cur == nil || f.snap.version > cur.version || (f.snap.version == cur.version && f.snap.reservedVersion > cur.reservedVersion) {
						e.cache.Store(f.snap)
					}
				}
				// If a caller recovers a driver panic, do not leave peers
				// blocked or give them a nil successful snapshot.
				if f.err == nil && f.snap == nil {
					f.err = errors.New("policy: snapshot build did not complete")
				}
				delete(e.inflight, key)
				close(f.done)
				e.flightMu.Unlock()
			}()
			e.observeSnapshotRebuild()
			buildCtx, cancel := context.WithTimeout(ctx, snapshotBuildTimeout)
			defer cancel()
			f.snap, f.err = e.compileSnapshotForRegistry(buildCtx, st, ver, reservedVersion, prefixes)
			if err := buildCtx.Err(); err != nil {
				f.snap, f.err, f.retry = nil, err, ctx.Err() != nil
			}
		}()
		return f.snap, f.err
	}
}

func (e *Engine) loadSnapshotForTx(ctx context.Context, tx storage.Store, baseVersion int64) (*policySnapshot, error) {
	snap, _, err := e.loadSnapshotForTxObserved(ctx, tx, baseVersion)
	return snap, err
}

// loadSnapshotForTxObserved reuses the compiled in-memory snapshot when baseVersion > 0 matches the cached
// version (valid inside an active transaction before any policy table has been modified). When
// baseVersion <= 0 (e.g. after policy writes inside the tx), it reads directly from tx without
// modifying the global cache.
func (e *Engine) loadSnapshotForTxObserved(ctx context.Context, tx storage.Store, baseVersion int64) (*policySnapshot, string, error) {
	if baseVersion > 0 {
		if cur := e.cache.Load(); cur != nil && cur.version == baseVersion && cur.reservedVersion == e.registry.reservedRev() {
			return cur, "hit", nil
		}
		// An active write transaction can hold a policy fence. Never join
		// another transaction's flight or publish from this path.
		snap, err := e.compileSnapshot(ctx, tx, baseVersion)
		return snap, "bypass", err
	}
	return e.loadSnapshotObserved(ctx, tx, false)
}

// CachedVersion returns the PolicyVersion of the currently cached compiled snapshot,
// or 0 if no snapshot is cached yet.
func (e *Engine) CachedVersion() int64 {
	if cur := e.cache.Load(); cur != nil {
		return cur.version
	}
	return 0
}

// InvalidateCache clears the compiled policy snapshot cache immediately.
func (e *Engine) InvalidateCache() {
	e.cache.Store(nil)
}

// StartRevisionSync subscribes to broadcaster on ch and invalidates the local compiled
// snapshot cache whenever a higher policy revision is published. The returned channel closes
// once ctx is canceled or the subscription ends.
func (e *Engine) StartRevisionSync(ctx context.Context, broadcaster coord.RevisionBroadcaster, ch coord.RevisionChannel, onRevision ...func(int64)) (<-chan struct{}, error) {
	if e == nil || broadcaster == nil {
		done := make(chan struct{})
		close(done)
		return done, nil
	}
	if ch == "" {
		ch = coord.PolicyRevision
	}
	revs, err := broadcaster.SubscribeRevisions(ctx, ch)
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for rev := range revs {
			if rev <= 0 {
				continue
			}
			if cur := e.cache.Load(); cur != nil && rev > cur.version {
				e.cache.CompareAndSwap(cur, nil)
			}
			for _, fn := range onRevision {
				if fn != nil {
					fn(rev)
				}
			}
		}
	}()
	return done, nil
}

// compileSnapshot instruments the work rather than waiting on a single-flight
// leader, so coalesced waiters and cache hits generate no duplicate spans.
func (e *Engine) compileSnapshot(ctx context.Context, st storage.Store, ver int64) (*policySnapshot, error) {
	reservedVersion, prefixes := e.registry.reservedSnapshot()
	return e.compileSnapshotForRegistry(ctx, st, ver, reservedVersion, prefixes)
}

func (e *Engine) compileSnapshotForRegistry(ctx context.Context, st storage.Store, ver int64, reservedVersion uint64, prefixes []string) (snap *policySnapshot, err error) {
	if holder := e.tracer.Load(); holder != nil && holder.tracer != nil {
		spanCtx, finish := holder.tracer.Start(ctx, "policy.snapshot.rebuild")
		if spanCtx != nil {
			ctx = spanCtx
		}
		if finish != nil {
			defer func() { finish(err) }()
		}
	}
	return buildCompiledSnapshotForRegistry(ctx, st, ver, reservedVersion, prefixes)
}

func buildCompiledSnapshotForRegistry(ctx context.Context, st storage.Store, ver int64, reservedVersion uint64, prefixes []string) (*policySnapshot, error) {
	realms, err := st.ListRealms(ctx)
	if err != nil {
		return nil, err
	}
	scopes, err := st.ListScopeNodes(ctx, storage.ScopeFilter{})
	if err != nil {
		return nil, err
	}
	roles, err := st.ListRoles(ctx, storage.RoleFilter{})
	if err != nil {
		return nil, err
	}
	groups, err := st.ListGroups(ctx, storage.GroupFilter{})
	if err != nil {
		return nil, err
	}
	bindings, err := st.ListAllBindings(ctx)
	if err != nil {
		return nil, err
	}

	snap := &policySnapshot{
		version:                  ver,
		reservedVersion:          reservedVersion,
		reservedResourcePrefixes: prefixes,
		realms:                   make(map[string]domainid.Realm, len(realms)),
		realmBoundaryErr:         make(map[string]error, len(realms)),
		scopesByID:               make(map[string]authz.ScopeNode, len(scopes)),
		childrenByParent:         make(map[string][]string, len(scopes)),
		ancestorsByID:            make(map[string][]authz.ScopeNode, len(scopes)),
		rolesByID:                make(map[string]compiledRole, len(roles)),
		groupParents:             make(map[string]map[string]string),
		accountGroups:            make(map[string]map[string][]string),
		bindingIdxBySubject:      make(map[subjectIndexKey][]int),
		allBindings:              bindings,
	}
	for _, r := range realms {
		snap.realms[r.ID] = r
		if !r.System {
			if _, bErr := domain.ValidateBusinessBoundaryWith(r.Boundary, prefixes); bErr != nil {
				snap.realmBoundaryErr[r.ID] = bErr
			}
		}
	}
	for _, n := range scopes {
		snap.scopesByID[n.ID] = n
		if n.ParentID != "" {
			snap.childrenByParent[n.ParentID] = append(snap.childrenByParent[n.ParentID], n.ID)
		}
	}
	for _, ids := range snap.childrenByParent {
		slices.Sort(ids)
	}
	for _, n := range scopes {
		ids := scope.AncestorIDs(n.Path)
		if len(ids) == 0 {
			snap.ancestorsByID[n.ID] = []authz.ScopeNode{n}
			continue
		}
		chain := make([]authz.ScopeNode, 0, len(ids))
		complete := true
		for _, id := range ids {
			anc, exists := snap.scopesByID[id]
			if !exists {
				complete = false
				break
			}
			chain = append(chain, anc)
		}
		if complete {
			snap.ancestorsByID[n.ID] = chain
		}
	}
	for _, r := range roles {
		snap.rolesByID[r.ID] = compileRole(r)
	}
	for _, g := range groups {
		if snap.groupParents[g.RealmID] == nil {
			snap.groupParents[g.RealmID] = make(map[string]string)
		}
		snap.groupParents[g.RealmID][g.ID] = g.ParentID
		if len(g.MemberIDs) > 0 {
			if snap.accountGroups[g.RealmID] == nil {
				snap.accountGroups[g.RealmID] = make(map[string][]string)
			}
			for _, accID := range g.MemberIDs {
				snap.accountGroups[g.RealmID][accID] = append(snap.accountGroups[g.RealmID][accID], g.ID)
			}
		}
	}
	for i := range bindings {
		b := &bindings[i]
		key := subjectIndexKey{realmID: b.RealmID, subjectType: b.SubjectType, subjectID: b.SubjectID}
		snap.bindingIdxBySubject[key] = append(snap.bindingIdxBySubject[key], i)
	}
	return snap, nil
}

func expandGroupSet(direct []string, parents map[string]string) map[string]bool {
	if len(direct) == 0 {
		return nil
	}
	visited := make(map[string]bool, len(direct))
	for _, gid := range direct {
		for gid != "" && !visited[gid] {
			parent, exists := parents[gid]
			if !exists { // A stale parent ID is not a group in this realm.
				break
			}
			visited[gid] = true
			gid = parent
		}
	}
	return visited
}

func (s *policySnapshot) resolveAncestors(scopeID string) ([]authz.ScopeNode, bool) {
	chain, ok := s.ancestorsByID[scopeID]
	return chain, ok
}

func (s *policySnapshot) expandAccountGroups(realmID, accountID string) []string {
	visited := s.expandAccountGroupSet(realmID, accountID)
	if len(visited) == 0 {
		return nil
	}
	out := make([]string, 0, len(visited))
	for id := range visited {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func (s *policySnapshot) expandAccountGroupSet(realmID, accountID string) map[string]bool {
	return expandGroupSet(s.accountGroups[realmID][accountID], s.groupParents[realmID])
}

// subjectBindings returns only the account's and its effective groups' bindings,
// in their original ordinal order, so callers can scan root -> leaf without
// changing which binding appears first in matched-role, reason or trace output.
func (s *policySnapshot) subjectBindings(realmID, accountID string, groups map[string]bool) []int {
	direct := s.bindingIdxBySubject[subjectIndexKey{realmID, authz.SubjectTypeAccount, accountID}]
	if len(groups) == 0 {
		return direct
	}
	count := len(direct)
	for id := range groups {
		count += len(s.bindingIdxBySubject[subjectIndexKey{realmID, authz.SubjectTypeGroup, id}])
	}
	if count == len(direct) {
		return direct
	}
	merged := make([]int, 0, count)
	merged = append(merged, direct...)
	for id := range groups {
		merged = append(merged, s.bindingIdxBySubject[subjectIndexKey{realmID, authz.SubjectTypeGroup, id}]...)
	}
	slices.Sort(merged)
	return merged
}

func (s *policySnapshot) roleByID(id string, overrides map[string]compiledRole) (compiledRole, bool) {
	if overrides != nil {
		if r, ok := overrides[id]; ok {
			return r, true
		}
	}
	r, ok := s.rolesByID[id]
	return r, ok
}

func (cr compiledRole) matchesDenyRule(perm string) bool {
	for _, r := range cr.rules {
		if r.isDeny && MatchPattern(r.pattern, perm) {
			return true
		}
	}
	return false
}
