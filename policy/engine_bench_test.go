package policy_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

// Vary only the number of unrelated bindings. Exactly one matches the caller.
func BenchmarkPolicyEngine_HighCardinalityScope(b *testing.B) {
	for _, n := range []int{1, 1000} {
		b.Run(fmt.Sprintf("bindings=%d", n), func(b *testing.B) {
			_, eng, reqs := policyBenchmarkFixture(b, n)
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				if ok, err := eng.Check(ctx, reqs[0]); err != nil || !ok {
					b.Fatalf("check: allowed=%v err=%v", ok, err)
				}
			}
		})
	}
}

// Each op is the same five permissions for one principal and scope. Preserve
// both baselines when adding a batch API that does not construct traces.
func BenchmarkPolicyEngine_CheckMany(b *testing.B) {
	st, eng, reqs := policyBenchmarkFixture(b, 1)
	b.Run("serial_5", func(b *testing.B) {
		ctx := b.Context()
		b.ReportAllocs()
		for b.Loop() {
			for i, req := range reqs {
				if ok, err := eng.Check(ctx, req); err != nil || ok != (i%2 == 0) {
					b.Fatalf("check %d: allowed=%v err=%v", i, ok, err)
				}
			}
		}
	})
	b.Run("batch_trace_5", func(b *testing.B) {
		ctx := b.Context()
		b.ReportAllocs()
		for b.Loop() {
			var decisions []authz.PolicyDecision
			err := st.WithSnapshot(ctx, func(tx storage.Store) error {
				var e error
				decisions, _, e = eng.EvaluateBatchOnSnapshot(ctx, tx, reqs)
				return e
			})
			if err != nil || len(decisions) != len(reqs) {
				b.Fatalf("batch: length=%d err=%v", len(decisions), err)
			}
			for i, dec := range decisions {
				if dec.Allowed != (i%2 == 0) {
					b.Fatalf("decision %d: allowed=%v", i, dec.Allowed)
				}
			}
		}
	})
	b.Run("batch_boolean_5", func(b *testing.B) {
		ctx := b.Context()
		b.ReportAllocs()
		for b.Loop() {
			flags, err := eng.CheckMany(ctx, reqs)
			if err != nil || len(flags) != len(reqs) {
				b.Fatalf("batch: length=%d err=%v", len(flags), err)
			}
			for i, ok := range flags {
				if ok != (i%2 == 0) {
					b.Fatalf("decision %d: %v", i, ok)
				}
			}
		}
	})
}

func policyBenchmarkFixture(b *testing.B, bindings int) (storage.Store, *policy.Engine, []authz.PolicyRequest) {
	b.Helper()
	ctx := b.Context()
	st := memory.New()
	reg := policy.NewRegistry()
	codes := []string{"orders:items.read", "orders:items.write", "orders:items.list", "orders:items.delete", "orders:items.view"}
	role := authz.PolicyRole{ID: "reader", RealmID: "customers", ScopeID: "org_a", Name: "Reader", Rules: map[string]authz.Effect{}}
	var reqs []authz.PolicyRequest
	now := time.Now().UTC()
	for i, code := range codes {
		if err := reg.RegisterNew(authz.Permission{Code: code}); err != nil {
			b.Fatal(err)
		}
		if i%2 == 0 {
			role.Rules[code] = authz.EffectAllow
		}
		reqs = append(reqs, authz.PolicyRequest{
			Principal: domainid.Principal{RealmID: role.RealmID, AccountID: "acc_0"},
			Target:    authz.EvalTarget{ScopeID: role.ScopeID}, Permission: code, Now: now,
		})
	}
	sc := scope.NewService(st, authz.EnterpriseScopeSchema())
	if _, err := sc.EnsureRoot(ctx, "Root"); err != nil {
		b.Fatal(err)
	}
	if _, err := sc.CreateNode(ctx, authz.ScopeNode{ID: role.ScopeID, ParentID: authz.RootScopeID, Kind: "org", Slug: "a", Name: "A"}); err != nil {
		b.Fatal(err)
	}
	_, err := st.WithPolicyTx(ctx, func(tx storage.Store) error {
		if err := tx.CreateRealm(ctx, domainid.Realm{ID: role.RealmID, Name: "Customers", Enabled: true, RootScopeID: role.ScopeID, Boundary: codes}); err != nil {
			return err
		}
		if err := tx.UpsertRole(ctx, role); err != nil {
			return err
		}
		for i := range bindings {
			id := fmt.Sprintf("acc_%d", i)
			if err := tx.CreateAccount(ctx, domainid.Account{ID: id, RealmID: role.RealmID, Email: id + "@example.test", AdminState: domainid.AccountAdminEnabled}); err != nil {
				return err
			}
			if err := tx.CreateBinding(ctx, authz.PolicyBinding{
				ID: fmt.Sprintf("binding_%d", i), ScopeID: role.ScopeID, RealmID: role.RealmID,
				SubjectType: authz.SubjectTypeAccount, SubjectID: id, RoleID: role.ID,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	eng := policy.NewEngine(st, reg)
	if ok, err := eng.Check(ctx, reqs[0]); err != nil || !ok {
		b.Fatalf("warm up: allowed=%v err=%v", ok, err)
	}
	return st, eng, reqs
}
