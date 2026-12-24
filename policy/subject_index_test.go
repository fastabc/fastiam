package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

func TestSubjectBindingIndexPreservesDecisionAndTraceOrder(t *testing.T) {
	ctx := t.Context()
	const root, leaf = authz.RootScopeID, "descendant"
	const realm = domainid.SystemRealmID
	e := NewEngine(nil, nil)
	req := strictPolicyReq()
	req.Target.ScopeID = leaf

	build := func(version int64, leafEffect authz.Effect) *fixedPolicyTx {
		tx := newFixedPolicyTx(version, false)
		tx.scopes = append(tx.scopes, authz.ScopeNode{ID: leaf, ParentID: root, Depth: 1, Path: "/" + root + "/" + leaf})
		tx.groups = []domainid.Group{
			{ID: "parent", RealmID: realm},
			{ID: "child", RealmID: realm, ParentID: "parent", MemberIDs: []string{tx.actor.ID}},
			{ID: "remote", RealmID: "another-realm", MemberIDs: []string{tx.actor.ID}},
		}
		tx.roles = []authz.PolicyRole{
			{ID: "group-reader", ScopeID: root, SystemRealmOnly: true, Rules: map[string]authz.Effect{strictPermission: authz.EffectAllow}},
			{ID: "direct-reader", ScopeID: root, SystemRealmOnly: true, Rules: map[string]authz.Effect{strictPermission: authz.EffectAllow}},
			{ID: "leaf-role", ScopeID: leaf, SystemRealmOnly: true, Rules: map[string]authz.Effect{strictPermission: leafEffect}},
			{ID: "block", ScopeID: root, SystemRealmOnly: true, Rules: map[string]authz.Effect{strictPermission: authz.EffectDeny}},
		}
		tx.bindings = []authz.PolicyBinding{
			{ID: "a-leaf", RealmID: realm, ScopeID: leaf, SubjectType: authz.SubjectTypeAccount, SubjectID: tx.actor.ID, RoleID: "leaf-role"},
			{ID: "b-unrelated", RealmID: realm, ScopeID: root, SubjectType: authz.SubjectTypeAccount, SubjectID: "somebody-else", RoleID: "block", Inheritable: true},
			{ID: "c-parent", RealmID: realm, ScopeID: root, SubjectType: authz.SubjectTypeGroup, SubjectID: "parent", RoleID: "group-reader", Inheritable: true},
			{ID: "d-direct", RealmID: realm, ScopeID: root, SubjectType: authz.SubjectTypeAccount, SubjectID: tx.actor.ID, RoleID: "direct-reader", Inheritable: true},
			{ID: "e-noninherited", RealmID: realm, ScopeID: root, SubjectType: authz.SubjectTypeGroup, SubjectID: "child", RoleID: "block"},
		}
		return tx
	}
	read := build(1, authz.EffectAllow)
	snap, err := buildCompiledSnapshot(ctx, read, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := snap.subjectBindings(realm, read.actor.ID, snap.expandAccountGroupSet(realm, read.actor.ID))
	if want := []int{0, 2, 3, 4}; !slices.Equal(got, want) {
		t.Fatalf("subject index uses unrelated bindings or wrong ordinal: got %v want %v", got, want)
	}
	decisions, version, err := e.EvaluateBatchOnSnapshot(ctx, read, []authz.PolicyRequest{req})
	if err != nil || version != 1 || len(decisions) != 1 || !decisions[0].Allowed ||
		decisions[0].MatchedRole != "group-reader" || !strings.Contains(decisions[0].Reason, "binding c-parent") {
		t.Fatalf("ancestor/group binding order changed: %+v rev=%d err=%v", decisions, version, err)
	}
	if err := e.CheckAntiEscalationStrict(ctx, read, req.Principal, leaf, []string{strictPermission}); err != nil {
		t.Fatalf("normal binding validation lost allowed grant: %v", err)
	}
	write := build(2, authz.EffectDeny)
	decisions, version, err = e.EvaluateBatchOnSnapshot(ctx, write, []authz.PolicyRequest{req})
	if err != nil || version != 2 || len(decisions) != 1 || decisions[0].Allowed ||
		!strings.Contains(decisions[0].Reason, "binding a-leaf") {
		t.Fatalf("leaf DENY should override inherited ALLOW: %+v rev=%d err=%v", decisions, version, err)
	}
	if err := e.CheckAntiEscalationStrict(ctx, write, req.Principal, leaf, []string{strictPermission}); err == nil {
		t.Fatal("binding validation lost explicit deny")
	}
}
