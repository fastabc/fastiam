package policy_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/scope"
	"github.com/fastabc/fastiam/store/memory"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

func TestPolicyEngineGoldenTraceScenarios(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	reg := policy.NewRegistry()
	for _, code := range []string{"orders:items.read", "orders:items.write", "orders:items.delete"} {
		if err := reg.RegisterNew(authz.Permission{Code: code}); err != nil {
			t.Fatal(err)
		}
	}

	sc := scope.NewService(st, authz.EnterpriseScopeSchema())
	if _, err := sc.EnsureRoot(ctx, "Root"); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.CreateNode(ctx, authz.ScopeNode{ID: "org_a", ParentID: authz.RootScopeID, Kind: "org", Slug: "a", Name: "Org A"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.CreateNode(ctx, authz.ScopeNode{ID: "proj_a", ParentID: "org_a", Kind: "project", Slug: "pa", Name: "Project A"}); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.CreateNode(ctx, authz.ScopeNode{
		ID: "org_b", ParentID: authz.RootScopeID, Kind: "org", Slug: "b", Name: "Org B",
		Boundary: []string{"orders:items.read"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.CreateNode(ctx, authz.ScopeNode{ID: "proj_b", ParentID: "org_b", Kind: "project", Slug: "pb", Name: "Project B"}); err != nil {
		t.Fatal(err)
	}

	_, err := st.WithPolicyTx(ctx, func(tx storage.Store) error {
		if err := tx.CreateRealm(ctx, domainid.Realm{
			ID: "biz", Name: "Business", Enabled: true, RootScopeID: "org_a",
			Boundary: []string{"orders:items.*"},
		}); err != nil {
			return err
		}
		if err := tx.CreateRealm(ctx, domainid.Realm{
			ID: "biz_b", Name: "Business B", Enabled: true, RootScopeID: "org_b",
			Boundary: []string{"orders:items.*"},
		}); err != nil {
			return err
		}
		if err := tx.CreateRealm(ctx, domainid.Realm{
			ID: "disabled_realm", Name: "Disabled", Enabled: false, RootScopeID: "org_a",
			Boundary: []string{"orders:items.*"},
		}); err != nil {
			return err
		}
		for _, acc := range []domainid.Account{
			{ID: "acc_active", RealmID: "biz", Email: "active@example.test", AdminState: domainid.AccountAdminEnabled},
			{ID: "acc_disabled", RealmID: "biz", Email: "disabled@example.test", AdminState: domainid.AccountAdminDisabled},
			{ID: "acc_b", RealmID: "biz_b", Email: "b@example.test", AdminState: domainid.AccountAdminEnabled},
		} {
			if err := tx.CreateAccount(ctx, acc); err != nil {
				return err
			}
		}
		for _, role := range []authz.PolicyRole{
			{ID: "base_reader", RealmID: "biz", ScopeID: "org_a", Name: "Base Reader", Rules: map[string]authz.Effect{"orders:items.read": authz.EffectAllow}},
			{ID: "child_bad_cond", RealmID: "biz", ScopeID: "org_a", Name: "Child Bad Cond", InheritsFrom: "base_reader", ConditionJSON: `{invalid`, Rules: map[string]authz.Effect{"orders:items.write": authz.EffectAllow}},
			{ID: "role_b", RealmID: "biz_b", ScopeID: "org_b", Name: "Role B", Rules: map[string]authz.Effect{"orders:items.*": authz.EffectAllow}},
		} {
			if err := tx.UpsertRole(ctx, role); err != nil {
				return err
			}
		}
		for _, bind := range []authz.PolicyBinding{
			{ID: "bind_child", RealmID: "biz", ScopeID: "org_a", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_active", RoleID: "child_bad_cond", Inheritable: true},
			{ID: "bind_b", RealmID: "biz_b", ScopeID: "org_b", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_b", RoleID: "role_b", Inheritable: true},
		} {
			if err := tx.CreateBinding(ctx, bind); err != nil {
				return err
			}
		}
		return tx.CreateGrant(ctx, authz.ResourceGrant{
			ID: "grant_deny_1", RealmID: "biz", ScopeID: "proj_a",
			ResourceType: "order", ResourceID: "ord_1",
			SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_active",
			Action: "orders:items.read", Effect: authz.EffectDeny,
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := policy.NewEngine(st, reg)
	cases := []struct {
		name        string
		req         authz.PolicyRequest
		wantAllowed bool
		wantRole    string
		wantReason  string
		wantTrace   []authz.PolicyTraceStep
	}{
		{
			name: "disabled_account",
			req: authz.PolicyRequest{
				Principal:  domainid.Principal{RealmID: "biz", AccountID: "acc_disabled"},
				Target:     authz.EvalTarget{ScopeID: "proj_a"},
				Permission: "orders:items.read",
				Now:        now,
			},
			wantAllowed: false,
			wantReason:  "account disabled",
			wantTrace: []authz.PolicyTraceStep{
				{Step: 1, Name: "Account & Realm", Status: authz.TraceDeny, Detail: "account disabled"},
			},
		},
		{
			name: "disabled_realm",
			req: authz.PolicyRequest{
				Principal:  domainid.Principal{RealmID: "disabled_realm", AccountID: "acc_active"},
				Target:     authz.EvalTarget{ScopeID: "proj_a"},
				Permission: "orders:items.read",
				Now:        now,
			},
			wantAllowed: false,
			wantReason:  `realm "disabled_realm" is disabled`,
			wantTrace: []authz.PolicyTraceStep{
				{Step: 1, Name: "Account & Realm", Status: authz.TraceDeny, Detail: `realm "disabled_realm" is disabled`},
			},
		},
		{
			name: "non_system_realm_reserved_permission",
			req: authz.PolicyRequest{
				Principal:  domainid.Principal{RealmID: "biz", AccountID: "acc_active"},
				Target:     authz.EvalTarget{ScopeID: "proj_a"},
				Permission: "iam:accounts.read",
				Now:        now,
			},
			wantAllowed: false,
			wantReason:  `platform-reserved permission "iam:accounts.read" blocked for non-system realm`,
			wantTrace: []authz.PolicyTraceStep{
				{Step: 1, Name: "Account & Realm", Status: authz.TracePass, Detail: "account=acc_active realm=biz (business) active"},
				{Step: 2, Name: "Realm RootScope & Boundary", Status: authz.TraceDeny, Detail: `platform-reserved permission "iam:accounts.read" blocked for non-system realm`},
			},
		},
		{
			name: "machine_credential_missing_exact_ceiling",
			req: authz.PolicyRequest{
				Principal: domainid.Principal{
					RealmID: "biz", AccountID: "acc_active",
					CredentialKind: domainid.AuthenticatedClientCredentials,
				},
				Target:     authz.EvalTarget{ScopeID: "proj_a"},
				Permission: "orders:items.read",
				Now:        now,
			},
			wantAllowed: false,
			wantReason:  "machine credential requires an exact ceiling",
			wantTrace: []authz.PolicyTraceStep{
				{Step: 1, Name: "Account & Realm", Status: authz.TracePass, Detail: "account=acc_active realm=biz (business) active"},
				{Step: 2, Name: "Realm RootScope & Boundary", Status: authz.TracePass, Detail: "target=/root/org_a/proj_a within root=/root/org_a and boundary permits orders:items.read"},
				{Step: 3, Name: "Credential Ceiling", Status: authz.TraceDeny, Detail: "machine credential requires an exact ceiling"},
			},
		},
		{
			name: "ancestor_scope_boundary_blocks",
			req: authz.PolicyRequest{
				Principal:  domainid.Principal{RealmID: "biz_b", AccountID: "acc_b"},
				Target:     authz.EvalTarget{ScopeID: "proj_b"},
				Permission: "orders:items.write",
				Now:        now,
			},
			wantAllowed: false,
			wantReason:  `blocked by boundary on scope "org_b" (/root/org_b)`,
			wantTrace: []authz.PolicyTraceStep{
				{Step: 1, Name: "Account & Realm", Status: authz.TracePass, Detail: "account=acc_b realm=biz_b (business) active"},
				{Step: 2, Name: "Realm RootScope & Boundary", Status: authz.TracePass, Detail: "target=/root/org_b/proj_b within root=/root/org_b and boundary permits orders:items.write"},
				{Step: 3, Name: "Credential Ceiling", Status: authz.TraceSkip, Detail: "no credential ceiling attached"},
				{Step: 4, Name: "Scope Boundary", Status: authz.TraceDeny, Detail: `blocked by boundary on scope "org_b" (/root/org_b)`},
			},
		},
		{
			name: "role_inheritance_with_abac_condition_error_allows_parent",
			req: authz.PolicyRequest{
				Principal:  domainid.Principal{RealmID: "biz", AccountID: "acc_active"},
				Target:     authz.EvalTarget{ScopeID: "proj_a"},
				Permission: "orders:items.read",
				Now:        now,
			},
			wantAllowed: true,
			wantRole:    "base_reader",
			wantReason:  "allowed via binding bind_child (role base_reader at org_a)",
			wantTrace: []authz.PolicyTraceStep{
				{Step: 1, Name: "Account & Realm", Status: authz.TracePass, Detail: "account=acc_active realm=biz (business) active"},
				{Step: 2, Name: "Realm RootScope & Boundary", Status: authz.TracePass, Detail: "target=/root/org_a/proj_a within root=/root/org_a and boundary permits orders:items.read"},
				{Step: 3, Name: "Credential Ceiling", Status: authz.TraceSkip, Detail: "no credential ceiling attached"},
				{Step: 4, Name: "Scope Boundary", Status: authz.TracePass, Detail: "checked 3 ancestor nodes along /root/org_a/proj_a"},
				{Step: 5, Name: "RBAC + ABAC + ResourceGrant", Status: authz.TraceError, Detail: "groups=0 allow=true deny=false; condition_errors=[role child_bad_cond:"},
				{Step: 6, Name: "Final Decision", Status: authz.TraceAllow, Detail: "allowed via binding bind_child (role base_reader at org_a)"},
			},
		},
		{
			name: "resource_grant_deny_overrides_allow",
			req: authz.PolicyRequest{
				Principal:  domainid.Principal{RealmID: "biz", AccountID: "acc_active"},
				Target:     authz.EvalTarget{ScopeID: "proj_a", Resource: &authz.ResourceRef{Type: "order", ID: "ord_1"}},
				Permission: "orders:items.read",
				Now:        now,
			},
			wantAllowed: false,
			wantReason:  "explicit DENY via resource_grant grant_deny_1 (order:ord_1)",
			wantTrace: []authz.PolicyTraceStep{
				{Step: 1, Name: "Account & Realm", Status: authz.TracePass, Detail: "account=acc_active realm=biz (business) active"},
				{Step: 2, Name: "Realm RootScope & Boundary", Status: authz.TracePass, Detail: "target=/root/org_a/proj_a within root=/root/org_a and boundary permits orders:items.read"},
				{Step: 3, Name: "Credential Ceiling", Status: authz.TraceSkip, Detail: "no credential ceiling attached"},
				{Step: 4, Name: "Scope Boundary", Status: authz.TracePass, Detail: "checked 3 ancestor nodes along /root/org_a/proj_a"},
				{Step: 5, Name: "RBAC + ABAC + ResourceGrant", Status: authz.TraceError, Detail: "groups=0 allow=true deny=true; condition_errors=[role child_bad_cond:"},
				{Step: 6, Name: "Final Decision", Status: authz.TraceDeny, Detail: "explicit DENY via resource_grant grant_deny_1 (order:ord_1)"},
			},
		},
	}

	var revision int64
	batchReqs := make([]authz.PolicyRequest, 0, len(cases))
	batchWant := make([]bool, 0, len(cases))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := eng.Evaluate(ctx, tc.req)
			if err != nil {
				t.Fatalf("Evaluate error: %v", err)
			}
			if revision == 0 {
				revision = dec.Revision
			}
			if dec.Revision != revision {
				t.Fatalf("Revision = %d, want %d", dec.Revision, revision)
			}
			if dec.Allowed != tc.wantAllowed || dec.MatchedRole != tc.wantRole || dec.Reason != tc.wantReason {
				t.Fatalf("decision mismatch:\n got={allowed:%v role:%q reason:%q}\nwant={allowed:%v role:%q reason:%q}",
					dec.Allowed, dec.MatchedRole, dec.Reason, tc.wantAllowed, tc.wantRole, tc.wantReason)
			}
			if len(dec.Trace) != len(tc.wantTrace) {
				t.Fatalf("trace len = %d, want %d: %+v", len(dec.Trace), len(tc.wantTrace), dec.Trace)
			}
			for i, wantStep := range tc.wantTrace {
				gotStep := dec.Trace[i]
				detailOK := gotStep.Detail == wantStep.Detail ||
					(wantStep.Status == authz.TraceError && strings.HasPrefix(gotStep.Detail, wantStep.Detail))
				if gotStep.Step != wantStep.Step || gotStep.Name != wantStep.Name || gotStep.Status != wantStep.Status || !detailOK {
					t.Fatalf("trace[%d] mismatch:\n got=%+v\nwant=%+v", i, gotStep, wantStep)
				}
			}
		})
		batchReqs = append(batchReqs, tc.req)
		batchWant = append(batchWant, tc.wantAllowed)
	}

	// Scenario 8: CheckMany matches per-request Check and Evaluate decisions.
	gotBatch, err := eng.CheckMany(ctx, batchReqs)
	if err != nil {
		t.Fatalf("CheckMany error: %v", err)
	}
	if !slices.Equal(gotBatch, batchWant) {
		t.Fatalf("CheckMany = %v, want %v", gotBatch, batchWant)
	}
	for i, req := range batchReqs {
		ok, err := eng.Check(ctx, req)
		if err != nil || ok != batchWant[i] {
			t.Fatalf("Check[%d] = (%v, %v), want %v", i, ok, err, batchWant[i])
		}
	}
}
