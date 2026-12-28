package policy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
)

// SpanStarter abstracts optional distributed tracing without coupling policy to any telemetry SDK.
type SpanStarter interface {
	Start(ctx context.Context, name string) (context.Context, func(err error))
}

// DryRunImpact describes how a proposed role update would change permissions for an affected account.
type DryRunImpact struct {
	AccountID string   `json:"account_id"`
	RealmID   string   `json:"realm_id"`
	ScopeID   string   `json:"scope_id"`
	Gained    []string `json:"gained,omitempty"`
	Lost      []string `json:"lost,omitempty"`
}

// MetricsObserver receives low-cardinality policy evaluation and snapshot rebuild events.
// Host telemetry adapters satisfy this interface directly without coupling policy to them.
type MetricsObserver interface {
	ObservePolicyEvaluation(outcome, cache string)
	ObservePolicySnapshotRebuild()
}

type tracerHolder struct{ tracer SpanStarter }

type metricsHolder struct {
	obs MetricsObserver
}

// EngineOption configures optional Engine dependencies.
type EngineOption func(*Engine)

// WithClock overrides the clock used when PolicyRequest.Now is zero.
func WithClock(fn func() time.Time) EngineOption {
	return func(e *Engine) {
		if fn != nil {
			e.now = fn
		}
	}
}

// WithTracer attaches a SpanStarter for snapshot rebuild tracing.
func WithTracer(t SpanStarter) EngineOption {
	return func(e *Engine) {
		e.SetTracer(t)
	}
}

// WithMetrics attaches a low-cardinality MetricsObserver.
func WithMetrics(obs MetricsObserver) EngineOption {
	return func(e *Engine) {
		e.SetMetrics(obs)
	}
}

// Engine implements the 6-step deterministic Realm + Typed Scope Tree + Virtual Leaf evaluator
// backed by a PolicyVersion-keyed compiled read-only snapshot cache.
type Engine struct {
	store       storage.Store
	registry    *Registry
	now         func() time.Time
	cache       atomic.Pointer[policySnapshot]
	metrics     atomic.Pointer[metricsHolder]
	tracer      atomic.Pointer[tracerHolder]
	constraints atomic.Pointer[map[string]ResourceConstraint]

	flightMu sync.Mutex
	inflight map[snapshotKey]*snapshotFlight
}

func (e *Engine) nowTime() time.Time {
	if e != nil && e.now != nil {
		return e.now().UTC()
	}
	return time.Now().UTC()
}

// RegisterConstraint registers a ResourceConstraint for its ResourceType (copy-on-write, concurrency-safe).
func (e *Engine) RegisterConstraint(c ResourceConstraint) {
	if e == nil || absentValue(c) || c.ResourceType() == "" {
		return
	}
	e.flightMu.Lock()
	defer e.flightMu.Unlock()
	next := make(map[string]ResourceConstraint)
	if cur := e.constraints.Load(); cur != nil {
		maps.Copy(next, *cur)
	}
	next[c.ResourceType()] = c
	e.constraints.Store(&next)
}

func (e *Engine) lookupConstraint(resourceType string) ResourceConstraint {
	if e == nil {
		return nil
	}
	if cur := e.constraints.Load(); cur != nil {
		return (*cur)[resourceType]
	}
	return nil
}

// NewEngine constructs a policy evaluation engine.
func NewEngine(store storage.Store, registry *Registry, opts ...EngineOption) *Engine {
	if registry == nil {
		registry = NewRegistry()
	}
	e := &Engine{store: store, registry: registry}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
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
				e.cache.Store(nil)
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

// IsPlatformReserved reports whether pattern is reserved for the system realm in this Engine's Registry.
func (e *Engine) IsPlatformReserved(pattern string) bool {
	if e == nil {
		return domain.IsPlatformReserved(pattern)
	}
	return e.registry.IsPlatformReserved(pattern)
}

// ValidateBusinessBoundary validates a non-system Realm boundary against built-in and
// Engine-scoped module reserved resource prefixes.
func (e *Engine) ValidateBusinessBoundary(boundary []string) error {
	if e == nil {
		_, err := domain.ValidateBusinessBoundary(boundary)
		return err
	}
	return e.registry.ValidateBusinessBoundary(boundary)
}

// SetMetrics attaches an optional low-cardinality metrics observer (pass nil to detach).
func (e *Engine) SetMetrics(obs MetricsObserver) {
	if e == nil {
		return
	}
	if obs == nil {
		e.metrics.Store(nil)
		return
	}
	e.metrics.Store(&metricsHolder{obs: obs})
}

// SetTracer configures tracing of actual policy snapshot compilation, not
// of individual cached checks or the policy data that they inspect.
func (e *Engine) SetTracer(tracer SpanStarter) {
	if tracer == nil {
		e.tracer.Store(nil)
		return
	}
	e.tracer.Store(&tracerHolder{tracer: tracer})
}

func (e *Engine) observeEvaluation(outcome, cache string) {
	if h := e.metrics.Load(); h != nil && h.obs != nil {
		h.obs.ObservePolicyEvaluation(outcome, cache)
	}
}

func (e *Engine) observeDecision(dec authz.PolicyDecision, err error, cache string) {
	if err != nil {
		e.observeEvaluation("error", cache)
		return
	}
	if dec.Allowed {
		e.observeEvaluation("allow", cache)
		return
	}
	e.observeEvaluation("deny", cache)
}

func (e *Engine) observeSnapshotRebuild() {
	if h := e.metrics.Load(); h != nil && h.obs != nil {
		h.obs.ObservePolicySnapshotRebuild()
	}
}

// Registry exposes the permission registry used by this engine.
func (e *Engine) Registry() *Registry { return e.registry }

// Check executes the low-allocation no-trace fast path returning only the boolean allow decision.
func (e *Engine) Check(ctx context.Context, req authz.PolicyRequest) (bool, error) {
	var allowed bool
	err := e.store.WithSnapshot(ctx, func(tx storage.Store) error {
		snap, cacheState, err := e.loadSnapshotObserved(ctx, tx, true)
		if err != nil {
			e.observeEvaluation("error", cacheState)
			return err
		}
		dec, evalErr := e.evaluateWithSnapshot(ctx, tx, snap, req, nil, nil, false, false)
		e.observeDecision(dec, evalErr, cacheState)
		allowed = dec.Allowed
		return evalErr
	})
	return allowed && err == nil, err
}

// CheckDecision executes the no-trace fast path returning Allowed and (on deny) Reason without
// allocating trace steps. Intended for HTTP authorization middleware.
func (e *Engine) CheckDecision(ctx context.Context, req authz.PolicyRequest) (authz.PolicyDecision, error) {
	var dec authz.PolicyDecision
	err := e.store.WithSnapshot(ctx, func(tx storage.Store) error {
		snap, cacheState, err := e.loadSnapshotObserved(ctx, tx, true)
		if err != nil {
			e.observeEvaluation("error", cacheState)
			return err
		}
		var evalErr error
		dec, evalErr = e.evaluateWithSnapshot(ctx, tx, snap, req, nil, nil, false, true)
		e.observeDecision(dec, evalErr, cacheState)
		return evalErr
	})
	if err != nil {
		return authz.PolicyDecision{}, err
	}
	return dec, nil
}

// CheckOnTx evaluates a single boolean authorization check on an active transaction using the
// low-allocation no-trace fast path. When baseVersion > 0 matches the cached compiled snapshot
// version (valid before policy writes within the tx), the in-memory snapshot is reused without
// reloading the 5 policy tables; pass baseVersion <= 0 after policy writes to force a direct tx read.
func (e *Engine) CheckOnTx(ctx context.Context, tx storage.Store, baseVersion int64, req authz.PolicyRequest) (bool, string, error) {
	snap, cacheState, err := e.loadSnapshotForTxObserved(ctx, tx, baseVersion)
	if err != nil {
		e.observeEvaluation("error", cacheState)
		return false, "", err
	}
	dec, err := e.evaluateWithSnapshot(ctx, tx, snap, req, nil, nil, false, true)
	e.observeDecision(dec, err, cacheState)
	return dec.Allowed, dec.Reason, err
}

// Evaluate executes the 6-step authorization pipeline on a consistent read snapshot using the Revision cache.
func (e *Engine) Evaluate(ctx context.Context, req authz.PolicyRequest) (authz.PolicyDecision, error) {
	var dec authz.PolicyDecision
	err := e.store.WithSnapshot(ctx, func(tx storage.Store) error {
		snap, cacheState, err := e.loadSnapshotObserved(ctx, tx, true)
		if err != nil {
			e.observeEvaluation("error", cacheState)
			return err
		}
		var evalErr error
		dec, evalErr = e.evaluateWithSnapshot(ctx, tx, snap, req, nil, nil, true, true)
		e.observeDecision(dec, evalErr, cacheState)
		return evalErr
	})
	if err != nil {
		return authz.PolicyDecision{}, err
	}
	return dec, nil
}

// EvaluateOnTx evaluates a single request directly against an active transaction without touching the global cache.
func (e *Engine) EvaluateOnTx(ctx context.Context, tx storage.Store, req authz.PolicyRequest) (authz.PolicyDecision, error) {
	snap, cacheState, err := e.loadSnapshotObserved(ctx, tx, false)
	if err != nil {
		e.observeEvaluation("error", cacheState)
		return authz.PolicyDecision{}, err
	}
	dec, err := e.evaluateWithSnapshot(ctx, tx, snap, req, nil, nil, true, true)
	e.observeDecision(dec, err, cacheState)
	return dec, err
}

// EvaluateBatchOnTx evaluates the transaction's state, which can include
// uncommitted policy changes. It never reads or publishes the shared cache.
func (e *Engine) EvaluateBatchOnTx(ctx context.Context, tx storage.Store, reqs []authz.PolicyRequest) ([]authz.PolicyDecision, int64, error) {
	return e.evaluateBatch(ctx, tx, false, true, reqs)
}

// EvaluateBatchOnSnapshot evaluates requests on a caller-owned, committed
// read-only snapshot with full trace details. No write transaction may be passed here.
func (e *Engine) EvaluateBatchOnSnapshot(ctx context.Context, tx storage.Store, reqs []authz.PolicyRequest) ([]authz.PolicyDecision, int64, error) {
	return e.evaluateBatch(ctx, tx, true, true, reqs)
}

// CheckDecisionsOnSnapshot evaluates requests on a caller-owned, committed read-only
// snapshot using the low-allocation no-trace fast path (intended for PDP hot paths).
func (e *Engine) CheckDecisionsOnSnapshot(ctx context.Context, tx storage.Store, reqs []authz.PolicyRequest) ([]authz.PolicyDecision, int64, error) {
	return e.evaluateBatch(ctx, tx, true, false, reqs)
}

func (e *Engine) evaluateBatch(ctx context.Context, tx storage.Store, committed, wantTrace bool, reqs []authz.PolicyRequest) ([]authz.PolicyDecision, int64, error) {
	snap, cacheState, err := e.loadSnapshotObserved(ctx, tx, committed)
	if err != nil {
		e.observeEvaluation("error", cacheState)
		return nil, 0, err
	}
	out := make([]authz.PolicyDecision, len(reqs))
	accounts := make(map[accountCacheKey]*domainid.Account)
	batchNow := e.nowTime()
	for i, req := range reqs {
		if err := ctx.Err(); err != nil {
			e.observeEvaluation("error", cacheState)
			return nil, 0, err
		}
		if req.Now.IsZero() {
			req.Now = batchNow
		}
		dec, err := e.evaluateWithSnapshot(ctx, tx, snap, req, nil, accounts, wantTrace, wantTrace)
		e.observeDecision(dec, err, cacheState)
		if err != nil {
			return nil, 0, err
		}
		out[i] = dec
	}
	return out, snap.version, nil
}

// BatchCheck evaluates multiple requests atomically on one consistent read snapshot.
func (e *Engine) BatchCheck(ctx context.Context, reqs []authz.PolicyRequest) ([]authz.PolicyDecision, error) {
	var out []authz.PolicyDecision
	err := e.store.WithSnapshot(ctx, func(tx storage.Store) error {
		var evalErr error
		out, _, evalErr = e.EvaluateBatchOnSnapshot(ctx, tx, reqs)
		return evalErr
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Effective returns all registered permissions currently allowed for principal at target
// using one compiled snapshot and one account read (zero N+1 queries).
func (e *Engine) Effective(ctx context.Context, principal domainid.Principal, target authz.EvalTarget, now time.Time) ([]string, error) {
	if now.IsZero() {
		now = e.nowTime()
	}
	var allowed []string
	err := e.store.WithSnapshot(ctx, func(tx storage.Store) error {
		snap, err := e.loadSnapshot(ctx, tx, true)
		if err != nil {
			return err
		}
		realmObj, ok := snap.realms[principal.RealmID]
		if !ok || !realmObj.Enabled {
			return nil
		}
		perms := e.registry.List(realmObj.System)
		accounts := make(map[accountCacheKey]*domainid.Account, 1)
		req := authz.PolicyRequest{
			Principal: principal,
			Target:    target,
			Now:       now,
		}
		for _, p := range perms {
			if err := ctx.Err(); err != nil {
				return err
			}
			req.Permission = p.Code
			dec, err := e.evaluateWithSnapshot(ctx, tx, snap, req, nil, accounts, false, false)
			if err != nil {
				return err
			}
			if dec.Allowed {
				allowed = append(allowed, p.Code)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return allowed, nil
}

type accountCacheKey struct {
	realmID   string
	accountID string
}

func loadAccountCached(ctx context.Context, st storage.Store, realmID, accountID string, cache map[accountCacheKey]*domainid.Account) (domainid.Account, bool, error) {
	key := accountCacheKey{realmID: realmID, accountID: accountID}
	if cache != nil {
		if acc, seen := cache[key]; seen {
			if acc == nil {
				return domainid.Account{}, false, nil
			}
			return *acc, true, nil
		}
	}
	acc, err := st.GetAccount(ctx, realmID, accountID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			if cache != nil {
				cache[key] = nil
			}
			return domainid.Account{}, false, nil
		}
		return domainid.Account{}, false, err
	}
	if cache != nil {
		cp := acc
		cache[key] = &cp
	}
	return acc, true, nil
}

type lazyEvalContext struct {
	account domainid.Account
	node    authz.ScopeNode
	res     *authz.ResourceRef
	env     map[string]string
	now     time.Time
	built   bool
	ctx     EvalContext
}

func (l *lazyEvalContext) get() EvalContext {
	if !l.built {
		l.ctx = buildEvalContext(l.account, l.node, l.res, l.env, l.now)
		l.built = true
	}
	return l.ctx
}

func (e *Engine) evaluateWithSnapshot(
	ctx context.Context,
	st storage.Store,
	snap *policySnapshot,
	req authz.PolicyRequest,
	roleOverrides map[string]compiledRole,
	accountCache map[accountCacheKey]*domainid.Account,
	wantTrace bool,
	wantReason bool,
) (authz.PolicyDecision, error) {
	now := req.Now
	if now.IsZero() {
		now = e.nowTime()
	}
	var trace []authz.PolicyTraceStep
	if wantTrace {
		trace = make([]authz.PolicyTraceStep, 0, 6)
	}

	// Step 1: Account & Realm load and lifecycle validation.
	realmObj, account, trace, decided, dec, err := snap.checkAccountAndRealm(ctx, st, req.Principal, now, accountCache, wantTrace, wantReason, trace)
	if err != nil {
		return authz.PolicyDecision{}, err
	}
	if decided {
		return dec, nil
	}

	// Step 2: Realm RootScope & Permission Boundary hard enforcement.
	ancestors, targetNode, trace, decided, dec := snap.checkRealmAndRootScope(realmObj, req.Target.ScopeID, req.Permission, wantTrace, wantReason, trace)
	if decided {
		return dec, nil
	}

	// Step 3: Scoped credentials can only narrow the underlying RBAC grant.
	trace, decided, dec = snap.checkCredentialCeiling(req.Principal, targetNode, req.Permission, wantTrace, wantReason, trace)
	if decided {
		return dec, nil
	}

	// Step 4: Scope Boundary chain enforcement from root to targetNode.
	trace, decided, dec = checkScopeBoundaries(snap.version, ancestors, targetNode, req.Permission, wantTrace, wantReason, trace)
	if decided {
		return dec, nil
	}

	// Step 5: Policy matching (RBAC + ABAC + Virtual Leaf ResourceGrant).
	// EvalContext is constructed lazily ONLY when a candidate role actually carries an ABAC Condition.
	evalCtx := lazyEvalContext{
		account: account,
		node:    targetNode,
		res:     req.Target.Resource,
		env:     req.Env,
		now:     now,
	}
	groupSet := snap.expandAccountGroupSet(realmObj.ID, account.ID)

	out, decided, dec := snap.evaluatePolicyBindings(realmObj, account, groupSet, ancestors, targetNode, req.Permission, roleOverrides, &evalCtx, now, wantTrace, wantReason)
	if decided {
		return dec, nil
	}

	out, decided, dec, err = evaluateResourceGrants(ctx, st, snap.version, realmObj.ID, targetNode.ID, req.Target.Resource, req.Target.ConstraintTarget, e.lookupConstraint, account.ID, groupSet, req.Permission, now, wantTrace, wantReason, out)
	if err != nil {
		return authz.PolicyDecision{}, err
	}
	if decided {
		return dec, nil
	}

	// Step 6: Deterministic Resolution: Explicit DENY > ALLOW > Default DENY.
	return resolveFinalDecision(snap.version, len(groupSet), out, wantTrace, wantReason, trace), nil
}

type roleEvalOutcome struct {
	effect       authz.Effect
	roleID       string
	detailSuffix string
	condErrs     []string
}

// walkRoleChain traverses startID and its InheritsFrom ancestors in a cycle-safe,
// zero-allocation-for-small-chains manner, invoking visit for each compatible role.
// Returning false from visit stops traversal immediately.
func (snap *policySnapshot) walkRoleChain(
	overrides map[string]compiledRole,
	startID, bindingNodePath string,
	realmSystem bool,
	realmID string,
	visit func(cr compiledRole) bool,
) {
	var (
		visitedBuf [8]string
		visitedN   int
		visitedMap map[string]bool
	)
	curID := startID
	for curID != "" {
		if visitedN > 0 {
			if visitedMap != nil {
				if visitedMap[curID] {
					break
				}
				visitedMap[curID] = true
			} else {
				seen := false
				for i := range visitedN {
					if visitedBuf[i] == curID {
						seen = true
						break
					}
				}
				if seen {
					break
				}
				if visitedN < len(visitedBuf) {
					visitedBuf[visitedN] = curID
					visitedN++
				} else {
					visitedMap = make(map[string]bool, len(visitedBuf)+4)
					for _, id := range visitedBuf {
						visitedMap[id] = true
					}
					visitedMap[curID] = true
				}
			}
		} else {
			visitedBuf[0] = curID
			visitedN = 1
		}

		cr, ok := snap.roleByID(curID, overrides)
		if !ok {
			break
		}
		if cr.raw.SystemRealmOnly != realmSystem {
			break
		}
		if cr.raw.RealmID != "" && cr.raw.RealmID != realmID {
			break
		}
		if bindingNodePath != "" {
			roleScope, rsOK := snap.scopesByID[cr.raw.ScopeID]
			if !rsOK || !scope.IsWithinSubtree(bindingNodePath, roleScope.Path) {
				break
			}
		}
		if !visit(cr) {
			return
		}
		curID = cr.raw.InheritsFrom
	}
}

func evaluateRoleChain(
	snap *policySnapshot,
	overrides map[string]compiledRole,
	startID, bindingNodePath string,
	realmSystem bool,
	realmID, perm string,
	evalCtx *lazyEvalContext,
	collectCondErrs bool,
) roleEvalOutcome {
	var out roleEvalOutcome
	snap.walkRoleChain(overrides, startID, bindingNodePath, realmSystem, realmID, func(cr compiledRole) bool {
		if cr.condErr != nil {
			if collectCondErrs {
				out.condErrs = append(out.condErrs, fmt.Sprintf("role %s: %v", cr.raw.ID, cr.condErr))
			}
			// Fail-closed on malformed DENY condition: never allow a broken condition to disable a DENY rule.
			if cr.matchesDenyRule(perm) {
				out.effect = authz.EffectDeny
				out.roleID = cr.raw.ID
				out.detailSuffix = " [fail-closed malformed condition]"
				return false
			}
			return true
		}
		if cr.condition != nil {
			if !cr.matchesAnyRule(perm) {
				return true
			}
			condMatched, _ := cr.condition.Evaluate(evalCtx.get())
			if !condMatched {
				return true
			}
		}
		for _, r := range cr.rules {
			if !MatchPattern(r.pattern, perm) {
				continue
			}
			if r.isDeny {
				out.effect = authz.EffectDeny
				out.roleID = cr.raw.ID
				return false
			}
			if r.isAllow && out.effect == "" {
				out.effect = authz.EffectAllow
				out.roleID = cr.raw.ID
			}
		}
		return true
	})
	return out
}

func buildEvalContext(account domainid.Account, node authz.ScopeNode, res *authz.ResourceRef, env map[string]string, now time.Time) EvalContext {
	sub := maps.Clone(account.Attributes)
	if sub == nil {
		sub = make(map[string]string, 5)
	}
	sub["id"] = account.ID
	sub["realm_id"] = account.RealmID
	sub["kind"] = string(account.Kind)
	sub["email"] = account.Email
	sub["username"] = account.Username

	sc := maps.Clone(node.Attributes)
	if sc == nil {
		sc = make(map[string]string, 5)
	}
	sc["id"] = node.ID
	sc["kind"] = string(node.Kind)
	sc["slug"] = node.Slug
	sc["path"] = node.Path
	sc["owner_id"] = node.OwnerID

	var rc map[string]string
	if res != nil {
		if res.Attributes != nil {
			rc = maps.Clone(res.Attributes)
		} else {
			rc = make(map[string]string, 3)
		}
		rc["type"] = res.Type
		rc["id"] = res.ID
		rc["owner_id"] = res.OwnerID
	}

	ev := maps.Clone(env)
	return EvalContext{Subject: sub, Resource: rc, Scope: sc, Env: ev, Now: now}
}

func isTimeActive(now time.Time, startsAt, expiresAt *time.Time) bool {
	if startsAt != nil && now.Before(*startsAt) {
		return false
	}
	if expiresAt != nil && !now.Before(*expiresAt) {
		return false
	}
	return true
}

func matchesSubject(subjectType authz.SubjectType, subjectID, accountID string, groupSet map[string]bool) bool {
	switch subjectType {
	case authz.SubjectTypeAccount:
		return subjectID == accountID
	case authz.SubjectTypeGroup:
		return groupSet[subjectID]
	default:
		return false
	}
}

// credentialScopeAllows is shared by evaluation, candidate discovery and
// delegation. A missing exact scope must never become an unrestricted grant.
func (s *policySnapshot) credentialScopeAllows(c *domainid.CredentialCeiling, target authz.ScopeNode) bool {
	if c.ExactScope {
		return c.ScopeID != "" && target.ID == c.ScopeID
	}
	if c.ScopeID == "" {
		return true
	}
	base, ok := s.scopesByID[c.ScopeID]
	return ok && scope.IsWithinSubtree(target.Path, base.Path)
}
