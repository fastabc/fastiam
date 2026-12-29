package policy

import (
	"context"
	"fmt"
	"testing"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// Isolate snapshot compilation from database scan and row decoding. The input
// lists are read-only just as they are when returned by a snapshot transaction.
type snapshotBenchData struct {
	storage.Store
	realms   []domainid.Realm
	scopes   []authz.ScopeNode
	roles    []authz.PolicyRole
	groups   []domainid.Group
	bindings []authz.PolicyBinding
}

func (d *snapshotBenchData) ListRealms(context.Context) ([]domainid.Realm, error) {
	return d.realms, nil
}
func (d *snapshotBenchData) ListScopeNodes(context.Context, storage.ScopeFilter) ([]authz.ScopeNode, error) {
	return d.scopes, nil
}
func (d *snapshotBenchData) ListRoles(context.Context, storage.RoleFilter) ([]authz.PolicyRole, error) {
	return d.roles, nil
}
func (d *snapshotBenchData) ListGroups(context.Context, storage.GroupFilter) ([]domainid.Group, error) {
	return d.groups, nil
}
func (d *snapshotBenchData) ListAllBindings(context.Context) ([]authz.PolicyBinding, error) {
	return d.bindings, nil
}

// Each of the 10,000 accounts has one direct binding and belongs to one team
// under a common parent. B/op measures bytes allocated, not retained heap.
func BenchmarkPolicyEngine_CompileSnapshot10K(b *testing.B) {
	const realm, permission = "customers", "orders:items.read"
	const root = authz.RootScopeID
	st := &snapshotBenchData{
		realms: []domainid.Realm{{ID: realm, RootScopeID: root, Enabled: true, Boundary: []string{permission}}},
		scopes: []authz.ScopeNode{{ID: root}},
		roles:  []authz.PolicyRole{{ID: "reader", RealmID: realm, ScopeID: root, Rules: map[string]authz.Effect{permission: authz.EffectAllow}}},
		groups: []domainid.Group{{ID: "all", RealmID: realm, ScopeID: root}},
	}
	for i := range 100 {
		team := domainid.Group{ID: fmt.Sprintf("team_%d", i), ParentID: "all", RealmID: realm, ScopeID: root}
		for j := range 100 {
			id := fmt.Sprintf("account_%d", i*100+j)
			team.MemberIDs = append(team.MemberIDs, id)
			st.bindings = append(st.bindings, authz.PolicyBinding{
				ID: "binding_" + id, RealmID: realm, ScopeID: root,
				SubjectType: authz.SubjectTypeAccount, SubjectID: id, RoleID: "reader",
			})
		}
		st.groups = append(st.groups, team)
	}
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if snap, err := buildCompiledSnapshotForRegistry(ctx, st, 1, 0, nil); err != nil || snap == nil {
			b.Fatalf("compile snapshot: %v", err)
		}
	}
}
