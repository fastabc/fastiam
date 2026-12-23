// Package storetest provides a shared conformance test suite across all store.Store backends.
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
)

// Run exercises all 12 ports, transaction rollback, PolicyVersion monotonicity,
// realm retirement, scope tree mutations, invitations, and audit pruning.
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Helper()
	t.Run("RealmsAndTxRollback", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		now := time.Now().UTC().Truncate(time.Millisecond)

		if err := st.CreateRealm(ctx, domainid.Realm{
			ID: "r_temp", Name: "Temp", Enabled: true, RootScopeID: authz.RootScopeID,
			Boundary: []string{"app:*"}, AuthPolicy: domainid.DefaultAuthPolicy(), SessionPolicy: domainid.DefaultSessionPolicy("r_temp", ""),
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateRealm: %v", err)
		}
		if err := st.CreateRealm(ctx, domainid.Realm{
			ID: "r_temp", Name: "Dup", Enabled: true, RootScopeID: authz.RootScopeID,
		}); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("dup realm err = %v, want ErrConflict", err)
		}
		// Rollback inside WithTx.
		sentinel := errors.New("abort")
		if err := st.WithTx(ctx, func(tx store.Store) error {
			if err := tx.CreateRealm(ctx, domainid.Realm{ID: "r_rb", Name: "Rollback", Enabled: true, RootScopeID: authz.RootScopeID}); err != nil {
				return err
			}
			return sentinel
		}); !errors.Is(err, sentinel) {
			t.Fatalf("WithTx err = %v, want sentinel", err)
		}
		if _, err := st.GetRealm(ctx, "r_rb"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("rolled-back realm persisted: %v", err)
		}
		// Retire empty realm and ensure ID cannot be reused.
		if err := st.DeleteRealm(ctx, "r_temp"); err != nil {
			t.Fatalf("DeleteRealm: %v", err)
		}
		if err := st.CreateRealm(ctx, domainid.Realm{ID: "r_temp", Name: "Reused", Enabled: true, RootScopeID: authz.RootScopeID}); !errors.Is(err, store.ErrRealmRetired) || !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("retired realm reuse err = %v, want ErrRealmRetired", err)
		}
	})

	t.Run("PolicyVersionAndFence", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		v0, err := st.PolicyVersion(ctx)
		if err != nil {
			t.Fatal(err)
		}
		v1, err := st.WithPolicyTx(ctx, func(store.Store) error { return nil })
		if err != nil || v1 <= v0 {
			t.Fatalf("WithPolicyTx: v0=%d v1=%d err=%v", v0, v1, err)
		}
		// Unmodified fence returns 0 and leaves version unchanged.
		f0, err := st.WithPolicyFence(ctx, func(store.Store) error { return nil })
		if err != nil || f0 != 0 {
			t.Fatalf("clean WithPolicyFence = (%d, %v), want (0, nil)", f0, err)
		}
		v2, _ := st.PolicyVersion(ctx)
		if v2 != v1 {
			t.Fatalf("clean fence bumped policy version: %d -> %d", v1, v2)
		}
		// Mutating fence advances policy version.
		f1, err := st.WithPolicyFence(ctx, func(tx store.Store) error {
			return tx.UpsertRole(ctx, authz.PolicyRole{ID: "role_f", ScopeID: authz.RootScopeID, Name: "Fence", Rules: map[string]string{"app:read": authz.EffectAllow}})
		})
		if err != nil || f1 <= v1 {
			t.Fatalf("dirty WithPolicyFence = (%d, %v), want > %d", f1, err, v1)
		}
	})

	t.Run("DirectoryCredsSessionsInvitationsScopePolicyAudit", func(t *testing.T) {
		ctx := context.Background()
		st := newStore(t)
		now := time.Now().UTC().Truncate(time.Millisecond)

		rm := domainid.Realm{
			ID: "r1", Name: "Realm 1", Enabled: true, RootScopeID: authz.RootScopeID,
			Boundary: []string{"app:*"}, AuthPolicy: domainid.DefaultAuthPolicy(), SessionPolicy: domainid.DefaultSessionPolicy("r1", ""),
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.CreateRealm(ctx, rm); err != nil {
			t.Fatal(err)
		}
		// Scope tree CRUD + move + soft delete/restore/purge.
		if err := st.CreateScopeNode(ctx, authz.ScopeNode{ID: "org1", ParentID: authz.RootScopeID, Path: "/root/org1", Depth: 1, Kind: "org", Slug: "org1", Name: "Org 1", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateScopeNode(ctx, authz.ScopeNode{ID: "org2", ParentID: authz.RootScopeID, Path: "/root/org2", Depth: 1, Kind: "org", Slug: "org2", Name: "Org 2", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateScopeNode(ctx, authz.ScopeNode{ID: "proj1", ParentID: "org1", Path: "/root/org1/proj1", Depth: 2, Kind: "project", Slug: "proj1", Name: "Proj 1", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := st.MoveScopeSubtree(ctx, "proj1", "org2"); err != nil {
			t.Fatal(err)
		}
		moved, err := st.GetScopeNode(ctx, "proj1")
		if err != nil || moved.Path != "/root/org2/proj1" {
			t.Fatalf("MoveScopeSubtree: %+v err=%v", moved, err)
		}
		if err := st.SoftDeleteScopeNode(ctx, "proj1"); err != nil {
			t.Fatal(err)
		}
		if err := st.RestoreScopeNode(ctx, "proj1"); err != nil {
			t.Fatal(err)
		}
		// Account + non-empty realm delete guard.
		acc := domainid.Account{ID: "acc1", RealmID: "r1", Kind: domainid.AccountKindHuman, Username: "alice", Email: "alice@example.test", DisplayName: "Alice", AdminState: domainid.AccountAdminEnabled, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateAccount(ctx, acc); err != nil {
			t.Fatal(err)
		}
		if err := st.DeleteRealm(ctx, "r1"); !errors.Is(err, store.ErrRealmNotEmpty) {
			t.Fatalf("non-empty realm delete err = %v", err)
		}
		locked, err := st.LockAccountForLogin(ctx, "r1", "alice")
		if err != nil || locked.ID != "acc1" {
			t.Fatalf("LockAccountForLogin: %+v err=%v", locked, err)
		}
		// Group & member.
		if err := st.CreateGroup(ctx, domainid.Group{ID: "grp1", RealmID: "r1", ScopeID: "org2", Name: "Team", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := st.AddGroupMember(ctx, "r1", "grp1", "acc1"); err != nil {
			t.Fatal(err)
		}
		mids, err := st.ListGroupMemberIDs(ctx, "r1", "grp1")
		if err != nil || len(mids) != 1 || mids[0] != "acc1" {
			t.Fatalf("ListGroupMemberIDs: %v %v", mids, err)
		}
		// Credential & Session & Invitation CAS.
		if err := st.CreateCredential(ctx, domainid.Credential{ID: "cred1", RealmID: "r1", AccountID: "acc1", Type: domainid.CredentialTypePAT, SecretHash: "hash_pat_1", CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateSession(ctx, domainid.Session{ID: "sess1", RealmID: "r1", AccountID: "acc1", BindingKey: "default", TokenHash: "hash_sess_1", ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		inv := domainid.Invitation{ID: "inv1", RealmID: "r1", ScopeID: "org2", Email: "bob@example.test", TokenHash: "hash_inv_1", InvitedBy: "acc1", MaxUses: 1, Status: domainid.InvitationPending, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := st.CreateInvitation(ctx, inv); err != nil {
			t.Fatal(err)
		}
		if err := st.ConsumeInvitation(ctx, inv, now); err != nil {
			t.Fatal(err)
		}
		if err := st.ConsumeInvitation(ctx, inv, now); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("second ConsumeInvitation = %v, want ErrConflict", err)
		}
		// Client + OAuth AuthCode single-use consume.
		if err := st.CreateClient(ctx, domainid.Client{ID: "cli1", RealmID: "r1", Name: "Web", Kind: domainid.ClientKindWeb, Enabled: true, WorkloadSPIFFEURI: "spiffe://example.test/ns/app/sa/gw", AllowedPermissions: []string{"app:*"}, Revision: 1, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if cli, err := st.GetClientBySPIFFEURI(ctx, "spiffe://example.test/ns/app/sa/gw"); err != nil || cli.ID != "cli1" {
			t.Fatalf("GetClientBySPIFFEURI: %+v err=%v", cli, err)
		}
		if err := st.CreateOAuthAuthCode(ctx, domainid.OAuthAuthCode{CodeHash: "code_h1", RealmID: "r1", ClientID: "cli1", AccountID: "acc1", ExpiresAt: now.Add(time.Minute), CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ConsumeOAuthAuthCode(ctx, "code_h1", now); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ConsumeOAuthAuthCode(ctx, "code_h1", now); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("second ConsumeOAuthAuthCode = %v", err)
		}
		// Policy Role, Binding, Grant (including ConstraintJSON round-trip).
		if err := st.UpsertRole(ctx, authz.PolicyRole{ID: "role1", RealmID: "r1", ScopeID: "org2", Name: "Reader", Rules: map[string]string{"app:doc.read": authz.EffectAllow}, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateBinding(ctx, authz.PolicyBinding{ID: "bind1", ScopeID: "org2", RealmID: "r1", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc1", RoleID: "role1", Inheritable: true, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		cj := json.RawMessage(`{"namespace":"prod"}`)
		if err := st.CreateGrant(ctx, authz.ResourceGrant{ID: "gr1", ScopeID: "org2", RealmID: "r1", ResourceType: "doc", ResourceID: "d1", SubjectType: authz.SubjectTypeAccount, SubjectID: "acc1", Action: "app:doc.read", Effect: authz.EffectAllow, ConstraintJSON: cj, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		gotGrant, err := st.GetGrant(ctx, "gr1")
		if err != nil || string(gotGrant.ConstraintJSON) != string(cj) {
			t.Fatalf("grant ConstraintJSON round-trip: %+v err=%v", gotGrant, err)
		}
		// Audit + LoginEvent append/page/prune.
		if err := st.AppendAudit(ctx, domainaudit.Event{ID: "aud1", OccurredAt: now.Add(-2 * time.Hour), RealmID: "r1", ActorID: "acc1", ActorName: "Alice", ScopeID: "org2", Action: "doc.read", Result: domainaudit.OutcomeSuccess}); err != nil {
			t.Fatal(err)
		}
		if err := st.AppendLoginEvent(ctx, domainaudit.LoginEvent{ID: "log1", OccurredAt: now.Add(-2 * time.Hour), RealmID: "r1", AccountID: "acc1", Method: "password", Result: domainaudit.LoginOutcomeSuccess}); err != nil {
			t.Fatal(err)
		}
		if p, err := st.PageAudits(ctx, domainaudit.Filter{RealmID: "r1", Limit: 10}); err != nil || p.Total != 1 {
			t.Fatalf("PageAudits: %+v err=%v", p, err)
		}
		if n, err := st.PruneAudits(ctx, now.Add(-time.Hour)); err != nil || n != 1 {
			t.Fatalf("PruneAudits: n=%d err=%v", n, err)
		}
		if n, err := st.PruneLoginEvents(ctx, now.Add(-time.Hour)); err != nil || n != 1 {
			t.Fatalf("PruneLoginEvents: n=%d err=%v", n, err)
		}
	})
}
