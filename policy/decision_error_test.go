package policy_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store"
)

type failedSnapshotStore struct{ store.Store }

func (s failedSnapshotStore) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	if err := s.Store.WithSnapshot(ctx, fn); err != nil {
		return err
	}
	return context.DeadlineExceeded
}

func TestSnapshotFailureDiscardsAllow(t *testing.T) {
	ctx := t.Context()
	st, _, engine := setupFixture(t)
	req := authz.PolicyRequest{Principal: domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "acc_owner"}, Permission: "orders:items.read"}
	if allowed, err := engine.Check(ctx, req); err != nil || !allowed {
		t.Fatalf("expected owner access: %v", err)
	}
	engine = policy.NewEngine(failedSnapshotStore{st}, engine.Registry())
	check := func(name string, leaked bool, err error) {
		t.Helper()
		if leaked || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: result retained=%v, err=%v", name, leaked, err)
		}
	}
	ok, err := engine.Check(ctx, req)
	check("Check", ok, err)
	dec, err := engine.CheckDecision(ctx, req)
	check("CheckDecision", dec.Allowed, err)
	dec, err = engine.Evaluate(ctx, req)
	check("Evaluate", dec.Allowed, err)
	err = failedSnapshotStore{st}.WithSnapshot(ctx, func(tx store.Store) error {
		_, _, e := engine.EvaluateBatchOnSnapshot(ctx, tx, []authz.PolicyRequest{req})
		return e
	})
	check("EvaluateBatchOnSnapshot", false, err)
	perms, err := engine.Effective(ctx, req.Principal, req.Target, time.Time{})
	check("Effective", perms != nil, err)
	all, scopes, rev, err := engine.CandidateScopes(ctx, req.Principal, time.Time{})
	check("CandidateScopes", all || scopes != nil || rev != 0, err)
}

func TestBindingAndGrantExpiryIsExclusive(t *testing.T) {
	ctx := t.Context()
	st, _, engine := setupFixture(t)
	end := time.Now().UTC()
	_, err := st.WithPolicyTx(ctx, func(tx store.Store) error {
		if err := tx.CreateBinding(ctx, authz.PolicyBinding{
			ID: "temp", RealmID: domainid.SystemRealmID, ScopeID: "org_a", SubjectType: authz.SubjectTypeAccount,
			SubjectID: "acc_owner_temp", RoleID: "role_subadmin", ExpiresAt: &end,
		}); err != nil {
			return err
		}
		if err := tx.CreateAccount(ctx, domainid.Account{ID: "acc_owner_temp", RealmID: domainid.SystemRealmID, Email: "temp@example.test"}); err != nil {
			return err
		}
		return tx.CreateGrant(ctx, authz.ResourceGrant{
			ID: "temp-grant", RealmID: domainid.SystemRealmID, ScopeID: "org_a", SubjectType: authz.SubjectTypeAccount,
			SubjectID: "acc_owner_temp", ResourceType: "order", ResourceID: "o", Action: "orders:billing.export", Effect: authz.EffectAllow, ExpiresAt: &end,
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	req := authz.PolicyRequest{Principal: domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "acc_owner_temp"}, Target: authz.EvalTarget{ScopeID: "org_a", Resource: &authz.ResourceRef{Type: "order", ID: "o"}}}
	for _, perm := range []string{"orders:items.read", "orders:billing.export"} {
		req.Permission = perm
		req.Now = end.Add(-time.Nanosecond)
		if ok, err := engine.Check(ctx, req); err != nil || !ok {
			t.Fatalf("before expiry %s: %v", req.Permission, err)
		}
		req.Now = end
		if ok, err := engine.Check(ctx, req); err != nil || ok {
			t.Errorf("at expiry %s: allowed=%v err=%v", req.Permission, ok, err)
		}
	}
}
