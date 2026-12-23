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
