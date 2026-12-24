package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func seedAccount(t *testing.T, st store.Store) {
	t.Helper()
	ctx := t.Context()
	must(t, st.CreateRealm(ctx, domainid.Realm{ID: "app", Name: "App", Enabled: true, RootScopeID: authz.RootScopeID, Boundary: []string{"app:doc.read"}}))
	must(t, st.CreateAccount(ctx, domainid.Account{ID: "alice", RealmID: "app", Email: "alice@example.test", Kind: domainid.AccountKindHuman}))
}

func checkPolicyRevocation(t *testing.T, st store.Store) {
	ctx := t.Context()
	seedAccount(t, st)
	group := domainid.Group{ID: "readers", RealmID: "app", Name: "Readers", ScopeID: authz.RootScopeID, MemberIDs: []string{"alice"}}
	must(t, st.CreateGroup(ctx, group))
	must(t, st.UpsertRole(ctx, authz.PolicyRole{ID: "read", RealmID: "app", Name: "Read", ScopeID: authz.RootScopeID, Rules: map[string]authz.Effect{"app:doc.read": authz.EffectAllow}}))
	must(t, st.CreateBinding(ctx, authz.PolicyBinding{ID: "b", RealmID: "app", ScopeID: authz.RootScopeID, RoleID: "read", SubjectType: authz.SubjectTypeGroup, SubjectID: group.ID}))
	engine := policy.NewEngine(st, nil)
	req := authz.PolicyRequest{Principal: domainid.Principal{RealmID: "app", AccountID: "alice"}, Permission: "app:doc.read"}
	if ok, err := engine.Check(ctx, req); err != nil || !ok {
		t.Fatalf("initial grant: allowed=%v err=%v", ok, err)
	}
	change := func(name string, write func(store.Store) error, want bool) {
		t.Helper()
		before := engine.CachedVersion()
		rev, err := st.WithPolicyFence(ctx, func(tx store.Store) error {
			if err := write(tx); err != nil {
				return err
			}
			got, err := engine.CheckManyOnTx(ctx, tx, []authz.PolicyRequest{req})
			if err != nil || len(got) != 1 || got[0] != want {
				t.Errorf("%s inside fence: got %v err=%v, want %v", name, got, err, want)
			}
			return err
		})
		must(t, err)
		if rev <= before {
			t.Errorf("%s did not advance policy revision: %d -> %d", name, before, rev)
		}
		if got, err := engine.Check(ctx, req); err != nil || got != want {
			t.Errorf("%s after commit: allowed=%v err=%v, want %v", name, got, err, want)
		}
	}
	change("remove member", func(tx store.Store) error { return tx.RemoveGroupMember(ctx, "app", group.ID, "alice") }, false)
	change("add member", func(tx store.Store) error { return tx.AddGroupMember(ctx, "app", group.ID, "alice") }, true)
	group.MemberIDs = nil
	group.Name = "Renamed"
	change("rename group", func(tx store.Store) error { return tx.UpdateGroup(ctx, group) }, true)
	group.MemberIDs = []string{}
	change("clear members", func(tx store.Store) error { return tx.UpdateGroup(ctx, group) }, false)
	group.MemberIDs = []string{"alice"}
	change("replace members", func(tx store.Store) error { return tx.UpdateGroup(ctx, group) }, true)
	rm, err := st.GetRealm(ctx, "app")
	must(t, err)
	rm.Enabled = false
	change("disable realm", func(tx store.Store) error { return tx.UpdateRealm(ctx, rm) }, false)
}

func checkAccountDeletion(t *testing.T, st store.Store) {
	ctx := t.Context()
	seedAccount(t, st)
	now := time.Now().UTC().Truncate(time.Millisecond)
	must(t, st.CreateSession(ctx, domainid.Session{ID: "s", RealmID: "app", AccountID: "alice", TokenHash: "sess", ExpiresAt: now.Add(time.Hour)}))
	must(t, st.CreateCredential(ctx, domainid.Credential{ID: "c", RealmID: "app", AccountID: "alice", Type: domainid.CredentialTypePAT, SecretHash: "pat"}))
	must(t, st.PutPasswordReset(ctx, domainid.PasswordReset{RealmID: "app", AccountID: "alice", TokenHash: "reset", ExpiresAt: now.Add(time.Hour)}))
	must(t, st.CreateBinding(ctx, authz.PolicyBinding{ID: "b", RealmID: "app", ScopeID: authz.RootScopeID, RoleID: "read", SubjectType: authz.SubjectTypeAccount, SubjectID: "alice"}))
	must(t, st.CreateGrant(ctx, authz.ResourceGrant{ID: "g", RealmID: "app", ScopeID: authz.RootScopeID, ResourceType: "doc", ResourceID: "d", SubjectType: authz.SubjectTypeAccount, SubjectID: "alice", Action: "app:doc.read", Effect: authz.EffectAllow}))
	if err := st.DeleteAccount(ctx, "other", "alice"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("wrong realm delete: %v", err)
	}
	rev, err := st.WithPolicyFence(ctx, func(tx store.Store) error { return tx.DeleteAccount(ctx, "app", "alice") })
	must(t, err)
	if rev == 0 {
		t.Error("deletion did not advance the policy revision")
	}
	must(t, st.CreateAccount(ctx, domainid.Account{ID: "alice", RealmID: "app", Email: "new@example.test"}))
	absent := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s survived account deletion: %v", name, err)
		}
	}
	_, err = st.GetSessionByTokenHash(ctx, "sess")
	absent("session", err)
	_, err = st.GetCredentialBySecretHash(ctx, domainid.CredentialTypePAT, "pat")
	absent("credential", err)
	_, err = st.ConsumePasswordReset(ctx, "app", "reset", now)
	absent("password reset", err)
	_, err = st.GetBinding(ctx, "b")
	absent("binding", err)
	_, err = st.GetGrant(ctx, "g")
	absent("grant", err)
}

func checkInvitationCAS(t *testing.T, st store.Store) {
	ctx := t.Context()
	seedAccount(t, st)
	now := time.Now().UTC().Truncate(time.Millisecond)
	inv := domainid.Invitation{ID: "i", RealmID: "app", ScopeID: authz.RootScopeID, TokenHash: "invite", MaxUses: 3, Status: domainid.InvitationPending, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	must(t, st.CreateInvitation(ctx, inv))
	must(t, st.ConsumeInvitation(ctx, inv, now))
	for _, op := range []func(context.Context, domainid.Invitation, time.Time) error{st.ConsumeInvitation, st.RevokeInvitation} {
		if err := op(ctx, inv, now); !errors.Is(err, domain.ErrConflict) {
			t.Errorf("stale invitation accepted: %v", err)
		}
	}
	current, err := st.GetInvitation(ctx, inv.RealmID, inv.ID)
	must(t, err)
	if current.UsedCount != 1 || current.Status != domainid.InvitationPending {
		t.Fatal("stale invitation changed state")
	}
	if err := st.RevokeInvitation(ctx, current, inv.ExpiresAt); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("expired invitation revoked: %v", err)
	}
	must(t, st.RevokeInvitation(ctx, current, now))
}
