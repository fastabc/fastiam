package policy_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store"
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
	// The public effective report must honor the same constraints and DENY
	// precedence as enforcement, even for a user with an independent role.
	check := func(resource string, target any, allowed bool, sourceKind, sourceID string) {
		t.Helper()
		req := authz.PolicyRequest{Principal: p, Permission: "cfg:item.read", Now: now,
			Target: authz.EvalTarget{ScopeID: authz.RootScopeID, ConstraintTarget: target},
		}
		if resource != "" {
			req.Target.Resource = &authz.ResourceRef{Type: "appconfig", ID: resource}
		}
		err := st.WithSnapshot(ctx, func(tx store.Store) error {
			decs, _, err := eng.CheckDecisionsOnSnapshot(ctx, tx, []authz.PolicyRequest{req})
			if err != nil {
				return err
			}
			report, err := eng.EffectiveAttributionOnSnapshot(ctx, tx, req, []authz.Permission{{Code: req.Permission}})
			if err != nil {
				return err
			}
			if decs[0].Allowed != allowed || slices.Contains(report.Permissions, req.Permission) != allowed {
				t.Errorf("resource=%q target=%v: allowed=%v effective=%v want=%v", resource, target, decs[0].Allowed, report.Permissions, allowed)
			}
			if sourceKind == "" {
				if len(report.Entries) != 0 {
					t.Errorf("unexpected attribution: %+v", report.Entries)
				}
				return nil
			}
			wantEffect := authz.EffectDeny
			if allowed {
				wantEffect = authz.EffectAllow
			}
			if len(report.Entries) != 1 || report.Entries[0].Effect != wantEffect || len(report.Entries[0].Sources) != 1 {
				t.Errorf("resource=%q target=%v: wrong attribution %+v", resource, target, report.Entries)
			} else if src := report.Entries[0].Sources[0]; src.Kind != sourceKind || src.ID != sourceID || src.SubjectID != p.AccountID || src.ScopeID != req.Target.ScopeID {
				t.Errorf("resource=%q target=%v: wrong source %+v", resource, target, src)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	check("cfg1", "prod", true, "grant", "g1")
	check("cfg1", "dev", false, "", "")
	check("cfg1", nil, false, "", "")

	// F02: constrained DENY grant must fail closed when ConstraintTarget is absent (including typed nil).
	if _, err := st.WithPolicyTx(ctx, func(tx store.Store) error {
		if err := tx.UpsertRole(ctx, authz.PolicyRole{
			ID: "r_read", RealmID: "r1", ScopeID: authz.RootScopeID, Name: "Read",
			Rules:     map[string]authz.Effect{"cfg:item.read": authz.EffectAllow},
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if err := tx.CreateBinding(ctx, authz.PolicyBinding{
			ID: "b_read", RealmID: "r1", ScopeID: authz.RootScopeID,
			SubjectType: authz.SubjectTypeAccount, SubjectID: "acc1", RoleID: "r_read", CreatedAt: now,
		}); err != nil {
			return err
		}
		return tx.CreateGrant(ctx, authz.ResourceGrant{
			ID: "g_deny_prod", ScopeID: authz.RootScopeID, RealmID: "r1",
			ResourceType: "appconfig", ResourceID: "cfg2",
			SubjectType: authz.SubjectTypeAccount, SubjectID: "acc1",
			Action: "cfg:item.read", Effect: authz.EffectDeny,
			ConstraintJSON: json.RawMessage(`{"namespace":"prod"}`),
			CreatedAt:      now,
		})
	}); err != nil {
		t.Fatal(err)
	}
	check("cfg2", "dev", true, "binding", "b_read")
	check("cfg2", "prod", false, "grant", "g_deny_prod")
	check("cfg2", nil, false, "grant", "g_deny_prod")
	check("cfg2", (*string)(nil), false, "grant", "g_deny_prod")
	check("", nil, true, "binding", "b_read")
}
