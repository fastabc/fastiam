package policy_test

import (
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

func TestCredentialScopeSubtreeAndExactLimits(t *testing.T) {
	_, _, engine := setupFixture(t)
	const perm = "orders:items.read"
	for _, tc := range []struct {
		name, scope          string
		exact, parent, child bool
	}{
		{"subtree", "org_a", false, true, true},
		{"exact", "org_a", true, true, false},
		{"empty exact", "", true, false, false},
		{"unknown exact", "unknown", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := domainid.Principal{AccountID: "acc_subadmin", RealmID: domainid.SystemRealmID,
				Ceiling: &domainid.CredentialCeiling{ScopeID: tc.scope, Permissions: []string{perm}, ExactScope: tc.exact}}
			all, candidates, _, err := engine.CandidateScopes(t.Context(), p, time.Time{})
			if err != nil || all {
				t.Fatalf("CandidateScopes all=%v err=%v", all, err)
			}
			for target, want := range map[string]bool{"org_a": tc.parent, "prj_core": tc.child, "org_b": false} {
				_, candidate := candidates[target]
				allowed, err := engine.Check(t.Context(), authz.PolicyRequest{Principal: p, Target: authz.EvalTarget{ScopeID: target}, Permission: perm})
				if candidate != want || allowed != want || err != nil {
					t.Errorf("scope=%q candidate=%v allowed=%v err=%v want=%v", target, candidate, allowed, err, want)
				}
			}
		})
	}
}

func TestCandidateScopesMachineAndBusinessRealmRoot(t *testing.T) {
	st, _, engine := setupFixture(t)
	ctx := t.Context()
	// Machine credential without ExactScope ceiling must return empty candidates.
	mPrincipal := domainid.Principal{
		AccountID: "acc_subadmin", RealmID: domainid.SystemRealmID,
		CredentialKind: domainid.AuthenticatedClientCredentials,
		Ceiling:        &domainid.CredentialCeiling{ScopeID: "org_a", Permissions: []string{"orders:items.read"}, ExactScope: false},
	}
	all, cands, _, err := engine.CandidateScopes(ctx, mPrincipal, time.Time{})
	if err != nil || all || len(cands) != 0 {
		t.Fatalf("non-exact machine credential: all=%v cands=%v err=%v", all, cands, err)
	}
	// Business realm anchored at org_a with inheritable root binding must clip to org_a subtree (never allScopes=true).
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "biz_a", RootScopeID: "org_a", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, domainid.Account{ID: "biz_user", RealmID: "biz_a", AdminState: domainid.AccountAdminEnabled, Email: "b@a.test"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateBinding(ctx, authz.PolicyBinding{
		ID: "b_biz_root", RealmID: "biz_a", ScopeID: authz.RootScopeID,
		SubjectType: authz.SubjectTypeAccount, SubjectID: "biz_user", RoleID: "role_reader", Inheritable: true,
	}); err != nil {
		t.Fatal(err)
	}
	bizAll, bizCands, _, err := engine.CandidateScopes(ctx, domainid.Principal{RealmID: "biz_a", AccountID: "biz_user"}, time.Time{})
	if err != nil || bizAll {
		t.Fatalf("business realm root binding must not set allScopes=true: all=%v err=%v", bizAll, err)
	}
	if _, ok := bizCands["org_b"]; ok {
		t.Fatalf("business realm leaked sibling org_b: %v", bizCands)
	}
}
