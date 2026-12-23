package policy_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store/memory"
)

type nsConstraint struct{}

type nsRule struct{ namespace string }

func (nsRule) ResourceType() string { return "appconfig" }
func (r nsRule) Covers(target any) bool {
	ns, ok := target.(string)
	return ok && ns == r.namespace
}

func (nsConstraint) ResourceType() string { return "appconfig" }
func (nsConstraint) ParseGrant(raw json.RawMessage, _ []string) (policy.ResourceGrantRule, error) {
	var v struct {
		Namespace string `json:"namespace"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || v.Namespace == "" {
		return nil, policy.ErrInvalidConstraint
	}
	return nsRule{namespace: v.Namespace}, nil
}
func (nsConstraint) Discoverable(string) bool { return true }

func TestResourceConstraintGrantEnforcement(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	now := time.Now().UTC()
	if err := st.CreateRealm(ctx, domainid.Realm{
		ID: "r1", Name: "R1", Enabled: true, RootScopeID: authz.RootScopeID,
		Boundary: []string{"cfg:*"}, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, domainid.Account{
		ID: "acc1", RealmID: "r1", Kind: domainid.AccountKindHuman, Email: "a@example.test",
		AdminState: domainid.AccountAdminEnabled, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGrant(ctx, authz.ResourceGrant{
		ID: "g1", ScopeID: authz.RootScopeID, RealmID: "r1",
		ResourceType: "appconfig", ResourceID: "cfg1",
		SubjectType: authz.SubjectTypeAccount, SubjectID: "acc1",
		Action: "cfg:item.read", Effect: authz.EffectAllow,
		ConstraintJSON: json.RawMessage(`{"namespace":"prod"}`),
		CreatedAt:      now,
	}); err != nil {
		t.Fatal(err)
	}

	eng := policy.NewEngine(st, nil)
	eng.RegisterConstraint(nsConstraint{})

	p := domainid.Principal{RealmID: "r1", AccountID: "acc1"}
	allowedProd, err := eng.Check(ctx, authz.PolicyRequest{
		Principal: p, Permission: "cfg:item.read", Now: now,
		Target: authz.EvalTarget{
			ScopeID:          authz.RootScopeID,
			Resource:         &authz.ResourceRef{Type: "appconfig", ID: "cfg1"},
			ConstraintTarget: "prod",
		},
	})
	if err != nil || !allowedProd {
		t.Fatalf("prod constraint should allow: allowed=%v err=%v", allowedProd, err)
	}
	allowedDev, err := eng.Check(ctx, authz.PolicyRequest{
		Principal: p, Permission: "cfg:item.read", Now: now,
		Target: authz.EvalTarget{
			ScopeID:          authz.RootScopeID,
			Resource:         &authz.ResourceRef{Type: "appconfig", ID: "cfg1"},
			ConstraintTarget: "dev",
		},
	})
	if err != nil || allowedDev {
		t.Fatalf("dev constraint must deny: allowed=%v err=%v", allowedDev, err)
	}
	// Missing target must fail closed when grant carries ConstraintJSON.
	allowedNil, err := eng.Check(ctx, authz.PolicyRequest{
		Principal: p, Permission: "cfg:item.read", Now: now,
		Target: authz.EvalTarget{
			ScopeID:  authz.RootScopeID,
			Resource: &authz.ResourceRef{Type: "appconfig", ID: "cfg1"},
		},
	})
	if err != nil || allowedNil {
		t.Fatalf("nil constraint target must fail closed: allowed=%v err=%v", allowedNil, err)
	}
}
