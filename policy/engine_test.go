package policy_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

type testPolicyMetrics struct {
	mu       sync.Mutex
	evals    map[string]int
	rebuilds int
}

func (m *testPolicyMetrics) ObservePolicyEvaluation(outcome, cache string) {
	m.mu.Lock()
	if m.evals == nil {
		m.evals = make(map[string]int)
	}
	m.evals[outcome+"/"+cache]++
	m.mu.Unlock()
}

func (m *testPolicyMetrics) ObservePolicySnapshotRebuild() {
	m.mu.Lock()
	m.rebuilds++
	m.mu.Unlock()
}

type sharedCounters struct {
	listRealms, listScopes, listRoles, listGroups, listBinding, getScope, getAccount atomic.Int64
}

type instrumentedStore struct {
	storage.Store
	counts *sharedCounters
	delay  time.Duration
}

func newInstrumentedStore(base storage.Store) *instrumentedStore {
	return &instrumentedStore{Store: base, counts: &sharedCounters{}}
}
func (s *instrumentedStore) reset() {
	s.counts.listRealms.Store(0)
	s.counts.listScopes.Store(0)
	s.counts.listRoles.Store(0)
	s.counts.listGroups.Store(0)
	s.counts.listBinding.Store(0)
	s.counts.getScope.Store(0)
	s.counts.getAccount.Store(0)
}
func (s *instrumentedStore) wrap(tx storage.Store) storage.Store {
	return &instrumentedStore{Store: tx, counts: s.counts, delay: s.delay}
}
func (s *instrumentedStore) WithTx(ctx context.Context, fn func(storage.Store) error) error {
	return s.Store.WithTx(ctx, func(tx storage.Store) error { return fn(s.wrap(tx)) })
}
func (s *instrumentedStore) WithSnapshot(ctx context.Context, fn func(storage.Store) error) error {
	return s.Store.WithSnapshot(ctx, func(tx storage.Store) error { return fn(s.wrap(tx)) })
}
func (s *instrumentedStore) WithPolicyTx(ctx context.Context, fn func(storage.Store) error) (int64, error) {
	return s.Store.WithPolicyTx(ctx, func(tx storage.Store) error { return fn(s.wrap(tx)) })
}
func (s *instrumentedStore) ListRealms(ctx context.Context) ([]domainid.Realm, error) {
	s.counts.listRealms.Add(1)
	return s.Store.ListRealms(ctx)
}
func (s *instrumentedStore) ListScopeNodes(ctx context.Context, f storage.ScopeFilter) ([]authz.ScopeNode, error) {
	s.counts.listScopes.Add(1)
	return s.Store.ListScopeNodes(ctx, f)
}
func (s *instrumentedStore) ListRoles(ctx context.Context, f storage.RoleFilter) ([]authz.PolicyRole, error) {
	s.counts.listRoles.Add(1)
	return s.Store.ListRoles(ctx, f)
}
func (s *instrumentedStore) ListGroups(ctx context.Context, f storage.GroupFilter) ([]domainid.Group, error) {
	s.counts.listGroups.Add(1)
	return s.Store.ListGroups(ctx, f)
}
func (s *instrumentedStore) ListAllBindings(ctx context.Context) ([]authz.PolicyBinding, error) {
	s.counts.listBinding.Add(1)
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.Store.ListAllBindings(ctx)
}
func (s *instrumentedStore) GetScopeNode(ctx context.Context, id string) (authz.ScopeNode, error) {
	s.counts.getScope.Add(1)
	return s.Store.GetScopeNode(ctx, id)
}
func (s *instrumentedStore) GetAccount(ctx context.Context, realmID, accountID string) (domainid.Account, error) {
	s.counts.getAccount.Add(1)
	return s.Store.GetAccount(ctx, realmID, accountID)
}

func setupFixture(t *testing.T) (*instrumentedStore, *scope.Service, *policy.Engine) {
	t.Helper()
	ctx := context.Background()
	st := newInstrumentedStore(memory.New())
	reg := policy.NewRegistry()
	if err := reg.RegisterNew(authz.Permission{Code: "orders:items.read", Description: "Read orders"}, authz.Permission{Code: "orders:items.write", Description: "Write orders"}, authz.Permission{Code: "orders:billing.export", Description: "Export invoices"}); err != nil {
		t.Fatal(err)
	}

	sc := scope.NewService(st, authz.EnterpriseScopeSchema())
	if _, err := sc.EnsureRoot(ctx, "Root"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []authz.ScopeNode{
		{ID: "org_a", ParentID: authz.RootScopeID, Kind: "org", Slug: "org-a", Name: "Org A"},
		{ID: "org_b", ParentID: authz.RootScopeID, Kind: "org", Slug: "org-b", Name: "Org B"},
		{ID: "fld_eng", ParentID: "org_a", Kind: "folder", Slug: "eng", Name: "Engineering"},
		{ID: "prj_core", ParentID: "fld_eng", Kind: "project", Slug: "core", Name: "Core"},
		{ID: "prj_ro", ParentID: "org_a", Kind: "project", Slug: "readonly", Name: "ReadOnly", Boundary: []string{"orders:items.read"}},
	} {
		if _, err := sc.CreateNode(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.WithPolicyTx(ctx, func(tx storage.Store) error {
		_ = tx.CreateRealm(ctx, domainid.Realm{ID: domainid.SystemRealmID, Name: "System", System: true, Enabled: true, RootScopeID: authz.RootScopeID, Boundary: []string{"*"}})
		_ = tx.CreateRealm(ctx, domainid.Realm{ID: "customers", Name: "Customers", Enabled: true, RootScopeID: "org_a", Boundary: []string{"orders:items.read", "orders:items.write"}})
		for _, a := range []domainid.Account{
			{ID: "acc_owner", RealmID: domainid.SystemRealmID, Email: "owner@example.com", AdminState: domainid.AccountAdminEnabled},
			{ID: "acc_subadmin", RealmID: domainid.SystemRealmID, Email: "sub@example.com", AdminState: domainid.AccountAdminEnabled},
			{ID: "acc_alice", RealmID: "customers", Email: "alice@example.com", AdminState: domainid.AccountAdminEnabled, Attributes: map[string]string{"tier": "vip"}},
			{ID: "acc_bob", RealmID: "customers", Email: "bob@example.com", AdminState: domainid.AccountAdminEnabled, Attributes: map[string]string{"tier": "free"}},
		} {
			if err := tx.CreateAccount(ctx, a); err != nil {
				return err
			}
		}
		_ = tx.UpsertRole(ctx, authz.PolicyRole{ID: domainid.SystemOwnerRoleID, RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, SystemRealmOnly: true, BuiltIn: true, Name: "System Owner", Rules: map[string]authz.Effect{"*": authz.EffectAllow}})
		_ = tx.UpsertRole(ctx, authz.PolicyRole{
			ID: "role_subadmin", RealmID: domainid.SystemRealmID, ScopeID: "org_a", SystemRealmOnly: true, Name: "Org A Orders Admin",
			Rules: map[string]authz.Effect{"iam:roles.write": authz.EffectAllow, "iam:bindings.write": authz.EffectAllow, "orders:items.read": authz.EffectAllow, "orders:items.write": authz.EffectAllow},
		})
		_ = tx.CreateBinding(ctx, authz.PolicyBinding{ID: "bnd_owner", ScopeID: authz.RootScopeID, RealmID: domainid.SystemRealmID, SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_owner", RoleID: domainid.SystemOwnerRoleID, Inheritable: true})
		return tx.CreateBinding(ctx, authz.PolicyBinding{ID: "bnd_subadmin", ScopeID: "org_a", RealmID: domainid.SystemRealmID, SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_subadmin", RoleID: "role_subadmin", Inheritable: true})
	}); err != nil {
		t.Fatal(err)
	}
	return st, sc, policy.NewEngine(st, reg)
}

func TestSecurityRegressionsAntiEscalationAndFailClosed(t *testing.T) {
	ctx := context.Background()
	st, _, eng := setupFixture(t)
	owner := domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "acc_owner"}
	subAdmin := domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "acc_subadmin"}

	// 1. System role tamper & ScopeID immutability.
	if err := eng.ValidateRoleWrite(ctx, st, owner, authz.PolicyRole{ID: domainid.SystemOwnerRoleID, RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, SystemRealmOnly: true, Name: "Tampered", Rules: map[string]authz.Effect{"*": authz.EffectAllow}}); !errors.Is(err, policy.ErrSystemRoleImmutable) {
		t.Fatalf("1a: %v", err)
	}
	if err := eng.ValidateRoleWrite(ctx, st, owner, authz.PolicyRole{ID: "role_fake_sys", ScopeID: authz.RootScopeID, SystemRealmOnly: true, BuiltIn: true, Name: "Fake"}); !errors.Is(err, policy.ErrSystemRoleImmutable) {
		t.Fatalf("1b: %v", err)
	}
	if err := eng.ValidateRoleWrite(ctx, st, owner, authz.PolicyRole{ID: "role_subadmin", RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, SystemRealmOnly: true, Name: "Moved", Rules: map[string]authz.Effect{"orders:items.read": authz.EffectAllow}}); !errors.Is(err, policy.ErrRoleScopeImmutable) {
		t.Fatalf("1c: %v", err)
	}

	// 2. Role escalation (concrete, wildcard escape, platform-reserved on business role).
	if err := eng.ValidateRoleWrite(ctx, st, subAdmin, authz.PolicyRole{ID: "role_esc_concrete", RealmID: domainid.SystemRealmID, ScopeID: "org_a", SystemRealmOnly: true, Name: "Esc", Rules: map[string]authz.Effect{"orders:billing.export": authz.EffectAllow}}); !errors.Is(err, policy.ErrPrivilegeEscalation) {
		t.Fatalf("2a: %v", err)
	}
	if err := eng.ValidateRoleWrite(ctx, st, subAdmin, authz.PolicyRole{ID: "role_esc_wild", RealmID: domainid.SystemRealmID, ScopeID: "org_a", SystemRealmOnly: true, Name: "Wild", Rules: map[string]authz.Effect{"orders:items.*": authz.EffectAllow}}); !errors.Is(err, policy.ErrPrivilegeEscalation) {
		t.Fatalf("2b: %v", err)
	}
	if err := eng.ValidateRoleWrite(ctx, st, owner, authz.PolicyRole{ID: "role_biz_bad", RealmID: "customers", ScopeID: "org_a", Name: "BadBiz", Rules: map[string]authz.Effect{"iam:accounts.read": authz.EffectAllow}}); !errors.Is(err, domain.ErrPlatformReservedPermission) {
		t.Fatalf("2c: %v", err)
	}

	// 3. Cross-subtree binding blocked on write AND ignored at runtime.
	_, _ = st.WithPolicyTx(ctx, func(tx storage.Store) error {
		return tx.UpsertRole(ctx, authz.PolicyRole{ID: "role_org_a_only", RealmID: domainid.SystemRealmID, ScopeID: "org_a", SystemRealmOnly: true, Name: "Local", Rules: map[string]authz.Effect{"orders:items.read": authz.EffectAllow}})
	})
	if err := eng.ValidateBindingWrite(ctx, st, owner, authz.PolicyBinding{ID: "bnd_cross", ScopeID: "org_b", RealmID: domainid.SystemRealmID, SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_subadmin", RoleID: "role_org_a_only"}); !errors.Is(err, policy.ErrOutsideRoleScope) {
		t.Fatalf("3a: %v", err)
	}
	_, _ = st.WithPolicyTx(ctx, func(tx storage.Store) error {
		return tx.CreateBinding(ctx, authz.PolicyBinding{ID: "bnd_inj", ScopeID: "org_b", RealmID: domainid.SystemRealmID, SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_subadmin", RoleID: "role_org_a_only", Inheritable: true})
	})
	if dec, err := eng.Evaluate(ctx, authz.PolicyRequest{Principal: subAdmin, Target: authz.EvalTarget{ScopeID: "org_b"}, Permission: "orders:items.read"}); err != nil || dec.Allowed {
		t.Fatalf("3b: %+v err=%v", dec, err)
	}

	// 4. ResourceGrant escalation & realm boundary enforcement.
	if err := eng.ValidateGrantWrite(ctx, st, subAdmin, authz.ResourceGrant{ID: "g1", ScopeID: "org_a", RealmID: domainid.SystemRealmID, ResourceType: "order", ResourceID: "o1", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_subadmin", Action: "orders:billing.export", Effect: authz.EffectAllow}); !errors.Is(err, policy.ErrPrivilegeEscalation) {
		t.Fatalf("4a: %v", err)
	}
	if err := eng.ValidateGrantWrite(ctx, st, owner, authz.ResourceGrant{ID: "g2", ScopeID: "org_b", RealmID: "customers", ResourceType: "order", ResourceID: "o1", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_alice", Action: "orders:items.read", Effect: authz.EffectAllow}); !errors.Is(err, policy.ErrOutsideRealmScope) {
		t.Fatalf("4b: %v", err)
	}
	if err := eng.ValidateGrantWrite(ctx, st, owner, authz.ResourceGrant{ID: "g3", ScopeID: "org_a", RealmID: "customers", ResourceType: "order", ResourceID: "o1", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_alice", Action: "orders:billing.export", Effect: authz.EffectAllow}); !errors.Is(err, domain.ErrPlatformReservedPermission) {
		t.Fatalf("4c: %v", err)
	}

	// 5. Empty actor always rejected.
	if err := eng.CheckAntiEscalationStrict(ctx, st, domainid.Principal{}, "org_a", []string{"orders:items.read"}); !errors.Is(err, policy.ErrPrivilegeEscalation) {
		t.Fatalf("5a: %v", err)
	}
	if err := eng.ValidateBindingWrite(ctx, st, domainid.Principal{}, authz.PolicyBinding{ID: "bnd_empty", ScopeID: "org_a", RealmID: domainid.SystemRealmID, SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_subadmin", RoleID: "role_org_a_only"}); !errors.Is(err, policy.ErrPrivilegeEscalation) {
		t.Fatalf("5b: %v", err)
	}

	// 6. Malformed ABAC condition rejected on write + fail-closed on DENY role at runtime.
	if err := eng.ValidateRoleWrite(ctx, st, owner, authz.PolicyRole{ID: "r_bad", RealmID: "customers", ScopeID: "org_a", Name: "Bad", Rules: map[string]authz.Effect{"orders:items.read": authz.EffectAllow}, ConditionJSON: `{"field":"subject.tier","op":"bogus","value":"vip"}`}); !errors.Is(err, policy.ErrInvalidCondition) {
		t.Fatalf("6a: %v", err)
	}
	_, _ = st.WithPolicyTx(ctx, func(tx storage.Store) error {
		_ = tx.UpsertRole(ctx, authz.PolicyRole{ID: "r_allow", RealmID: "customers", ScopeID: "org_a", Name: "Allow", Rules: map[string]authz.Effect{"orders:items.read": authz.EffectAllow}})
		_ = tx.UpsertRole(ctx, authz.PolicyRole{ID: "r_bdeny", RealmID: "customers", ScopeID: "org_a", Name: "BrokenDeny", Rules: map[string]authz.Effect{"orders:items.read": authz.EffectDeny}, ConditionJSON: `{BROKEN JSON`})
		_ = tx.CreateBinding(ctx, authz.PolicyBinding{ID: "ba1", ScopeID: "org_a", RealmID: "customers", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_alice", RoleID: "r_allow", Inheritable: true})
		return tx.CreateBinding(ctx, authz.PolicyBinding{ID: "ba2", ScopeID: "org_a", RealmID: "customers", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_alice", RoleID: "r_bdeny", Inheritable: true})
	})
	decFC, err := eng.Evaluate(ctx, authz.PolicyRequest{Principal: domainid.Principal{RealmID: "customers", AccountID: "acc_alice"}, Target: authz.EvalTarget{ScopeID: "prj_core"}, Permission: "orders:items.read"})
	if err != nil || decFC.Allowed {
		t.Fatalf("6b fail-closed: %+v err=%v", decFC, err)
	}
	hasErrStep := false
	for _, s := range decFC.Trace {
		if s.Step == 5 && s.Status == "error" {
			hasErrStep = true
		}
	}
	if !hasErrStep {
		t.Fatalf("6c missing step 5 error trace: %+v", decFC.Trace)
	}
}

func TestSnapshotCacheSingleflightMetricsAndZeroNPlusOne(t *testing.T) {
	ctx := t.Context()
	st, _, eng := setupFixture(t)
	var metrics testPolicyMetrics
	eng.SetMetrics(&metrics)

	_, _ = st.WithPolicyTx(ctx, func(tx storage.Store) error {
		_ = tx.UpsertRole(ctx, authz.PolicyRole{ID: "role_cust_reader", RealmID: "customers", ScopeID: "org_a", Name: "Reader", Rules: map[string]authz.Effect{"orders:items.read": authz.EffectAllow}})
		return tx.CreateBinding(ctx, authz.PolicyBinding{ID: "bnd_alice", ScopeID: "org_a", RealmID: "customers", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_alice", RoleID: "role_cust_reader", Inheritable: true})
	})

	alice := domainid.Principal{RealmID: "customers", AccountID: "acc_alice"}
	target := authz.EvalTarget{ScopeID: "prj_core"}
	allowReq := authz.PolicyRequest{Principal: alice, Target: target, Permission: "orders:items.read"}
	denyReq := authz.PolicyRequest{Principal: alice, Target: target, Permission: "orders:items.write"}

	// Cold cache -> 1 rebuild (miss); warm checks -> 0 snapshot queries (hit).
	st.reset()
	if dec, err := eng.Evaluate(ctx, allowReq); err != nil || !dec.Allowed {
		t.Fatalf("cold Evaluate: %+v %v", dec, err)
	}
	if st.counts.listRoles.Load() != 1 || st.counts.listScopes.Load() != 1 || st.counts.listBinding.Load() != 1 {
		t.Fatalf("cold counts: %+v", st.counts)
	}
	st.reset()
	for range 20 {
		if ok, err := eng.Check(ctx, allowReq); err != nil || !ok {
			t.Fatalf("warm Check: %v %v", ok, err)
		}
	}
	if ok, err := eng.Check(ctx, denyReq); err != nil || ok {
		t.Fatalf("warm deny Check: %v %v", ok, err)
	}
	if st.counts.listRealms.Load() != 0 || st.counts.listScopes.Load() != 0 || st.counts.listRoles.Load() != 0 || st.counts.listGroups.Load() != 0 || st.counts.listBinding.Load() != 0 || st.counts.getScope.Load() != 0 {
		t.Fatalf("unexpected warm queries: %+v", st.counts)
	}

	// Effective -> 0 snapshot queries, 1 GetAccount.
	st.reset()
	if eff, err := eng.Effective(ctx, domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "acc_owner"}, target, time.Now().UTC()); err != nil || len(eff) < 20 {
		t.Fatalf("Effective: len=%d err=%v", len(eff), err)
	}
	if st.counts.listRoles.Load() != 0 || st.counts.listScopes.Load() != 0 || st.counts.listBinding.Load() != 0 || st.counts.getAccount.Load() != 1 {
		t.Fatalf("Effective N+1: %+v", st.counts)
	}

	// EvaluateBatchOnSnapshot -> direct snapshot path.
	if decs, _, err := eng.EvaluateBatchOnSnapshot(ctx, st, []authz.PolicyRequest{allowReq}); err != nil || len(decs) != 1 || !decs[0].Allowed {
		t.Fatalf("EvaluateBatchOnSnapshot: %+v %v", decs, err)
	}

	// 200 concurrent goroutines on PolicyVersion bump -> singleflight coalesces to 1 ListAllBindings!
	st.delay = 20 * time.Millisecond
	st.reset()
	_, _ = st.BumpPolicyVersion(ctx)
	const workers = 200
	start := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for range workers {
		wg.Go(func() {
			<-start
			if ok, err := eng.Check(ctx, allowReq); err != nil || !ok {
				errCh <- fmt.Errorf("ok=%v err=%v", ok, err)
			}
		})
	}
	close(start)
	wg.Wait()
	close(errCh)
	st.delay = 0
	for err := range errCh {
		t.Fatalf("singleflight Check: %v", err)
	}
	if got := st.counts.listBinding.Load(); got != 1 {
		t.Fatalf("ListAllBindings = %d across %d goroutines, want 1", got, workers)
	}

	// Delete binding invalidates cache immediately; verify Prometheus metrics recorded.
	_, _ = st.WithPolicyTx(ctx, func(tx storage.Store) error { return tx.DeleteBinding(ctx, "bnd_alice") })
	if dec, err := eng.Evaluate(ctx, allowReq); err != nil || dec.Allowed {
		t.Fatalf("post-delete Evaluate: %+v %v", dec, err)
	}
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	for _, want := range []string{"allow/miss", "allow/hit", "deny/hit", "deny/miss"} {
		if metrics.evals[want] == 0 {
			t.Errorf("missing metric %q: %+v", want, metrics.evals)
		}
	}
	if metrics.rebuilds != 3 {
		t.Errorf("rebuilds = %d, want 3", metrics.rebuilds)
	}
}

func TestDryRunTreeAndFastPathParity(t *testing.T) {
	ctx := t.Context()
	st, _, eng := setupFixture(t)

	// Permission tree separation.
	if biz := eng.Registry().Tree(false); len(biz) != 1 || biz[0].Key != "orders" || len(biz[0].Resources) != 2 {
		t.Fatalf("business tree: %+v", biz)
	}
	if sys := eng.Registry().Tree(true); len(sys) < 5 {
		t.Fatalf("system tree len=%d", len(sys))
	}

	// DryRunRoleReport: subadmin reduction + bounded active inheritance + ownership guards.
	if rpt, err := eng.DryRunRoleReport(ctx, authz.PolicyRole{
		ID: "role_subadmin", RealmID: domainid.SystemRealmID, ScopeID: "org_a", SystemRealmOnly: true, Name: "Reduced",
		Rules: map[string]authz.Effect{"orders:items.read": authz.EffectAllow},
	}, 20); err != nil || len(rpt.Impacts) != 3 || len(rpt.Impacts[0].Lost) == 0 || rpt.Impacts[0].ScopeID != "org_a" || rpt.Impacts[2].ScopeID != "prj_core" {
		t.Fatalf("subadmin dry-run: %+v %v", rpt, err)
	}

	base := authz.PolicyRole{ID: "base", ScopeID: "org_a", RealmID: "customers", Name: "Base", Rules: map[string]authz.Effect{"orders:items.read": authz.EffectAllow}}
	_, _ = st.WithPolicyTx(ctx, func(tx storage.Store) error {
		_ = tx.UpsertRole(ctx, base)
		_ = tx.UpsertRole(ctx, authz.PolicyRole{ID: "derived", ScopeID: "org_a", RealmID: "customers", Name: "Derived", InheritsFrom: base.ID})
		_ = tx.CreateGroup(ctx, domainid.Group{ID: "parent", Name: "Parent", RealmID: "customers", ScopeID: "org_a"})
		_ = tx.CreateGroup(ctx, domainid.Group{ID: "child", Name: "Child", ParentID: "parent", RealmID: "customers", ScopeID: "org_a"})
		_ = tx.AddGroupMember(ctx, "customers", "child", "acc_alice")
		past := time.Now().Add(-time.Hour)
		_ = tx.CreateBinding(ctx, authz.PolicyBinding{ID: "a", RealmID: "customers", ScopeID: "org_a", RoleID: "base", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_bob", ExpiresAt: &past})
		_ = tx.CreateBinding(ctx, authz.PolicyBinding{ID: "b", RealmID: "customers", ScopeID: "org_a", RoleID: "derived", SubjectType: authz.SubjectTypeGroup, SubjectID: "parent", Inheritable: true})
		return tx.CreateBinding(ctx, authz.PolicyBinding{ID: "c", RealmID: "customers", ScopeID: "org_a", RoleID: "base", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_alice"})
	})
	if rpt, err := eng.DryRunRoleReport(ctx, base, 1); err != nil || rpt.SampledCount != 1 || !rpt.Truncated || len(rpt.Impacts) != 0 {
		t.Fatalf("unchanged sample: %+v %v", rpt, err)
	}
	base.Rules = map[string]authz.Effect{}
	rpt, err := eng.DryRunRoleReport(ctx, base, 4)
	if err != nil || rpt.SampledCount != 4 || rpt.Truncated || len(rpt.Impacts) != 4 {
		t.Fatalf("bounded inheritance dry-run: %+v %v", rpt, err)
	}
	for i, id := range []string{"org_a", "fld_eng", "prj_ro", "prj_core"} {
		if rpt.Impacts[i].AccountID != "acc_alice" || rpt.Impacts[i].ScopeID != id || !slices.Equal(rpt.Impacts[i].Lost, []string{"orders:items.read"}) {
			t.Fatalf("impact[%d]: %+v", i, rpt.Impacts[i])
		}
	}
	if ok, err := eng.Check(ctx, authz.PolicyRequest{Principal: domainid.Principal{AccountID: "acc_alice", RealmID: "customers"}, Target: authz.EvalTarget{ScopeID: "prj_core"}, Permission: "orders:items.read"}); err != nil || !ok {
		t.Fatalf("dry-run mutated live state: %v %v", ok, err)
	}
	base.RealmID = "other"
	if err := eng.ValidateRoleWrite(ctx, st, domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "acc_owner"}, base); !errors.Is(err, policy.ErrRealmMismatch) {
		t.Fatalf("owner guard: %v", err)
	}
	if err := policy.ValidateRoleInheritance(ctx, st, authz.PolicyRole{ID: "child", RealmID: "other", ScopeID: "org_a", InheritsFrom: base.ID}); !errors.Is(err, policy.ErrRealmMismatch) {
		t.Fatalf("inheritance guard: %v", err)
	}

	// Check / CheckDecision / Evaluate parity across RBAC, ABAC, and boundary deny.
	_, _ = st.WithPolicyTx(ctx, func(tx storage.Store) error {
		_ = tx.UpsertRole(ctx, authz.PolicyRole{ID: "role_abac_vip", RealmID: "customers", ScopeID: "org_a", Name: "VIP", Rules: map[string]authz.Effect{"orders:items.write": authz.EffectAllow}, ConditionJSON: `{"field":"subject.tier","op":"eq","value":"vip"}`})
		_ = tx.CreateBinding(ctx, authz.PolicyBinding{ID: "bnd_a_vip", ScopeID: "org_a", RealmID: "customers", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_alice", RoleID: "role_abac_vip", Inheritable: true})
		return tx.CreateBinding(ctx, authz.PolicyBinding{ID: "bnd_b_vip", ScopeID: "org_a", RealmID: "customers", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_bob", RoleID: "role_abac_vip", Inheritable: true})
	})
	for _, tc := range []struct {
		name    string
		req     authz.PolicyRequest
		allowed bool
	}{
		{"rbac allow", authz.PolicyRequest{Principal: domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "acc_owner"}, Target: authz.EvalTarget{ScopeID: "prj_core"}, Permission: "orders:items.read"}, true},
		{"abac allow", authz.PolicyRequest{Principal: domainid.Principal{RealmID: "customers", AccountID: "acc_alice"}, Target: authz.EvalTarget{ScopeID: "prj_core"}, Permission: "orders:items.write"}, true},
		{"abac deny", authz.PolicyRequest{Principal: domainid.Principal{RealmID: "customers", AccountID: "acc_bob"}, Target: authz.EvalTarget{ScopeID: "prj_core"}, Permission: "orders:items.write"}, false},
		{"boundary deny", authz.PolicyRequest{Principal: domainid.Principal{RealmID: "customers", AccountID: "acc_alice"}, Target: authz.EvalTarget{ScopeID: "prj_ro"}, Permission: "orders:items.write"}, false},
	} {
		dec, err1 := eng.Evaluate(ctx, tc.req)
		ok, err2 := eng.Check(ctx, tc.req)
		cd, err3 := eng.CheckDecision(ctx, tc.req)
		if err1 != nil || err2 != nil || err3 != nil || dec.Allowed != tc.allowed || ok != tc.allowed || cd.Allowed != tc.allowed || len(dec.Trace) == 0 || len(cd.Trace) != 0 || (!tc.allowed && cd.Reason == "") {
			t.Fatalf("%s parity mismatch: eval=%+v check=%v cd=%+v errs=(%v,%v,%v)", tc.name, dec, ok, cd, err1, err2, err3)
		}
	}
}

func TestCandidateScopesAndEvalSession500Scopes(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	_ = st.CreateRealm(ctx, domainid.Realm{ID: domainid.SystemRealmID, Name: "System", System: true, Enabled: true, RootScopeID: authz.RootScopeID, Boundary: []string{"*"}})
	_ = st.CreateScopeNode(ctx, authz.ScopeNode{ID: authz.RootScopeID, Path: "/root", Kind: "root", Slug: "root", Name: "Root"})
	scopeIDs := make([]string, 0, 500)
	for i := range 500 {
		scID, tid := fmt.Sprintf("sc_tenant_%03d", i), fmt.Sprintf("tenant_%03d", i)
		_ = st.CreateScopeNode(ctx, authz.ScopeNode{ID: scID, ParentID: authz.RootScopeID, Path: "/root/" + scID, Depth: 1, Kind: "tenant", Slug: tid, Name: tid})
		scopeIDs = append(scopeIDs, scID)
	}
	for _, a := range []domainid.Account{
		{ID: "acc_editor", RealmID: domainid.SystemRealmID, Kind: domainid.AccountKindHuman, Email: "ed@fastdash.local", AdminState: domainid.AccountAdminEnabled},
		{ID: "acc_owner", RealmID: domainid.SystemRealmID, Kind: domainid.AccountKindHuman, Email: "own@fastdash.local", AdminState: domainid.AccountAdminEnabled},
	} {
		_ = st.CreateAccount(ctx, a)
	}
	for _, r := range []authz.PolicyRole{
		{ID: "role_ed", Name: "Editor", ScopeID: authz.RootScopeID, SystemRealmOnly: true, Rules: map[string]authz.Effect{"content:entries.read": "ALLOW", "media:assets.read": "ALLOW"}},
		{ID: "role_deny", Name: "Deny", ScopeID: authz.RootScopeID, SystemRealmOnly: true, Rules: map[string]authz.Effect{"content:*": "DENY", "media:*": "DENY"}},
		{ID: "role_owner", Name: "Owner", ScopeID: authz.RootScopeID, SystemRealmOnly: true, Rules: map[string]authz.Effect{"*": "ALLOW"}},
	} {
		_ = st.UpsertRole(ctx, r)
	}
	for _, b := range []authz.PolicyBinding{
		{ID: "b1", RealmID: domainid.SystemRealmID, ScopeID: "sc_tenant_010", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_editor", RoleID: "role_ed", Inheritable: true},
		{ID: "b2", RealmID: domainid.SystemRealmID, ScopeID: "sc_tenant_042", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_editor", RoleID: "role_ed", Inheritable: true},
		{ID: "b3", RealmID: domainid.SystemRealmID, ScopeID: "sc_tenant_042", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_editor", RoleID: "role_deny", Inheritable: true},
		{ID: "b_own", RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_owner", RoleID: "role_owner", Inheritable: true},
	} {
		_ = st.CreateBinding(ctx, b)
	}

	eng := policy.NewEngine(st, policy.NewRegistry())
	edP := domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "acc_editor"}
	ownP := domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "acc_owner"}

	if allEd, setEd, _, err := eng.CandidateScopes(ctx, edP, now); err != nil || allEd || len(setEd) != 2 {
		t.Fatalf("editor CandidateScopes: all=%v len=%d err=%v", allEd, len(setEd), err)
	}
	if allOwn, _, _, err := eng.CandidateScopes(ctx, ownP, now); err != nil || !allOwn {
		t.Fatalf("owner CandidateScopes: all=%v err=%v", allOwn, err)
	}
	if _, err := eng.WithEvalSession(ctx, edP, now, func(sess *policy.EvalSession) error {
		if sess.Store() == nil {
			t.Fatal("expected non-nil snapshot store on EvalSession")
		}
		if got := sess.CandidateScopeIDs(); !slices.Equal(got, []string{"sc_tenant_010", "sc_tenant_042"}) {
			t.Fatalf("editor CandidateScopeIDs = %v, want [sc_tenant_010 sc_tenant_042]", got)
		}
		return nil
	}); err != nil {
		t.Fatalf("editor WithEvalSession: %v", err)
	}
	if _, err := eng.WithEvalSession(ctx, ownP, now, func(sess *policy.EvalSession) error {
		if !sess.AllScopes() || sess.CandidateScopeIDs() != nil {
			t.Fatalf("owner EvalSession: all=%v scopes=%v", sess.AllScopes(), sess.CandidateScopeIDs())
		}
		return nil
	}); err != nil {
		t.Fatalf("owner WithEvalSession: %v", err)
	}

	evalAllowed := func(p domainid.Principal) ([]string, error) {
		var matched []string
		_, err := eng.WithEvalSession(ctx, p, now, func(sess *policy.EvalSession) error {
			if !sess.Available() {
				return nil
			}
			for _, scID := range scopeIDs {
				if !sess.HasCandidateScope(scID) {
					continue
				}
				ok, err := sess.Check(scID, "content:entries.read")
				if err != nil {
					return err
				}
				if ok {
					matched = append(matched, scID)
				}
			}
			return nil
		})
		return matched, err
	}

	if res, err := evalAllowed(edP); err != nil || len(res) != 1 || res[0] != "sc_tenant_010" {
		t.Fatalf("editor eval session: %+v err=%v", res, err)
	}

	durs := make([]time.Duration, 50)
	for i := range durs {
		t0 := time.Now()
		got, err := evalAllowed(edP)
		if err != nil || len(got) != 1 {
			t.Fatalf("iter %d: %+v %v", i, got, err)
		}
		durs[i] = time.Since(t0)
	}
	slices.Sort(durs)
	if p99 := durs[int(float64(len(durs))*0.99)]; p99 > 15*time.Millisecond {
		t.Fatalf("500-scope p99 = %v > 15ms", p99)
	}

	_ = st.DeleteBinding(ctx, "b1")
	_, _ = st.BumpPolicyVersion(ctx)
	if res, err := evalAllowed(edP); err != nil || len(res) != 0 {
		t.Fatalf("post-revoke: %+v %v", res, err)
	}
}

func BenchmarkPolicyEngine(b *testing.B) {
	ctx := context.Background()
	st := memory.New()
	reg := policy.NewRegistry()
	_ = reg.RegisterNew(authz.Permission{Code: "orders:items.read"}, authz.Permission{Code: "orders:items.write"})
	sc := scope.NewService(st, authz.EnterpriseScopeSchema())
	_, _ = sc.EnsureRoot(ctx, "Root")
	_, _ = sc.CreateNode(ctx, authz.ScopeNode{ID: "org_a", ParentID: authz.RootScopeID, Kind: "org", Slug: "a", Name: "A"})
	_, _ = sc.CreateNode(ctx, authz.ScopeNode{ID: "prj_1", ParentID: "org_a", Kind: "project", Slug: "p1", Name: "P1"})
	_, _ = st.WithPolicyTx(ctx, func(tx storage.Store) error {
		_ = tx.CreateRealm(ctx, domainid.Realm{ID: "customers", Name: "C", Enabled: true, RootScopeID: "org_a", Boundary: []string{"orders:items.read", "orders:items.write"}})
		_ = tx.CreateAccount(ctx, domainid.Account{ID: "acc_1", RealmID: "customers", Email: "a@b.c", AdminState: domainid.AccountAdminEnabled, Attributes: map[string]string{"tier": "vip"}})
		_ = tx.UpsertRole(ctx, authz.PolicyRole{ID: "r_rbac", RealmID: "customers", ScopeID: "org_a", Name: "RBAC", Rules: map[string]authz.Effect{"orders:items.read": authz.EffectAllow}})
		_ = tx.UpsertRole(ctx, authz.PolicyRole{ID: "r_abac", RealmID: "customers", ScopeID: "org_a", Name: "ABAC", Rules: map[string]authz.Effect{"orders:items.write": authz.EffectAllow}, ConditionJSON: `{"field":"subject.tier","op":"eq","value":"vip"}`})
		_ = tx.CreateBinding(ctx, authz.PolicyBinding{ID: "b1", ScopeID: "org_a", RealmID: "customers", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_1", RoleID: "r_rbac", Inheritable: true})
		return tx.CreateBinding(ctx, authz.PolicyBinding{ID: "b2", ScopeID: "org_a", RealmID: "customers", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_1", RoleID: "r_abac", Inheritable: true})
	})
	eng := policy.NewEngine(st, reg)
	rbacReq := authz.PolicyRequest{Principal: domainid.Principal{RealmID: "customers", AccountID: "acc_1"}, Target: authz.EvalTarget{ScopeID: "prj_1"}, Permission: "orders:items.read", Now: time.Now().UTC()}
	abacReq := authz.PolicyRequest{Principal: rbacReq.Principal, Target: rbacReq.Target, Permission: "orders:items.write", Now: rbacReq.Now}
	_, _ = eng.Check(ctx, rbacReq)

	b.Run("Check_RBAC", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if ok, err := eng.Check(ctx, rbacReq); err != nil || !ok {
				b.Fatal(err)
			}
		}
	})
	b.Run("Evaluate_RBAC", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if dec, err := eng.Evaluate(ctx, rbacReq); err != nil || !dec.Allowed {
				b.Fatal(err)
			}
		}
	})
	b.Run("Check_ABAC", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if ok, err := eng.Check(ctx, abacReq); err != nil || !ok {
				b.Fatal(err)
			}
		}
	})
	b.Run("Effective", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := eng.Effective(ctx, rbacReq.Principal, rbacReq.Target, rbacReq.Now); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestActorCoversWildcardAndSharedRoleInheritedReserved(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	now := time.Now().UTC()
	if err := st.CreateRealm(ctx, domainid.Realm{
		ID: "biz", Name: "Biz", Enabled: true, RootScopeID: authz.RootScopeID,
		Boundary: []string{"reports:*"}, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, domainid.Account{
		ID: "u1", RealmID: "biz", Kind: domainid.AccountKindHuman, Email: "u1@example.test",
		AdminState: domainid.AccountAdminEnabled, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRole(ctx, authz.PolicyRole{
		ID: "parent_admin", RealmID: "", SystemRealmOnly: false, ScopeID: authz.RootScopeID, Name: "Parent",
		Rules:     map[string]authz.Effect{"reports:admin.read": authz.EffectAllow},
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRole(ctx, authz.PolicyRole{
		ID: "biz_wild", RealmID: "biz", ScopeID: authz.RootScopeID, Name: "BizWild",
		Rules:     map[string]authz.Effect{"reports:*": authz.EffectAllow},
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateBinding(ctx, authz.PolicyBinding{
		ID: "b1", RealmID: "biz", ScopeID: authz.RootScopeID,
		SubjectType: authz.SubjectTypeAccount, SubjectID: "u1", RoleID: "biz_wild", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	reg := policy.NewRegistry()
	reg.RegisterPlatformReservedResourcePrefixes("reports:admin.")
	eng := policy.NewEngine(st, reg)
	actor := domainid.Principal{RealmID: "biz", AccountID: "u1"}

	if err := eng.CheckAntiEscalationStrict(ctx, st, actor, authz.RootScopeID, []string{"reports:*"}); !errors.Is(err, policy.ErrPrivilegeEscalation) {
		t.Fatalf("expected ErrPrivilegeEscalation for invalid realm boundary, got %v", err)
	}
	err := eng.ValidateRoleWrite(ctx, st, domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "sys"}, authz.PolicyRole{
		ID: "shared_child", RealmID: "", SystemRealmOnly: false, ScopeID: authz.RootScopeID, Name: "SharedChild",
		InheritsFrom: "parent_admin",
	})
	if !errors.Is(err, domain.ErrPlatformReservedPermission) {
		t.Fatalf("expected ErrPlatformReservedPermission for shared role inheriting reserved rule, got %v", err)
	}
}
