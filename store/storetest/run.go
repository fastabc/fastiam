// Package storetest provides a shared conformance test suite across all store.Store backends.
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"math"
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
	t.Run("PolicyRevocation", func(t *testing.T) { checkPolicyRevocation(t, newStore(t)) })
	t.Run("AccountDeletion", func(t *testing.T) { checkAccountDeletion(t, newStore(t)) })
	t.Run("InvitationCAS", func(t *testing.T) { checkInvitationCAS(t, newStore(t)) })
	t.Run("ParityMatrix", func(t *testing.T) { checkParityMatrix(t, newStore) })
	t.Run("ExternalIdentityLifecycle", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		seedAccount(t, st)
		now := time.Now().UTC().Truncate(time.Millisecond)
		must(t, st.CreateAccount(ctx, domainid.Account{
			ID: "bob", RealmID: "app", Kind: domainid.AccountKindHuman,
			Username: "bob", Email: "bob@example.test", DisplayName: "Bob",
			AdminState: domainid.AccountAdminEnabled, CreatedAt: now, UpdatedAt: now,
		}))
		must(t, st.CreateRealm(ctx, domainid.Realm{ID: "other", Name: "Other", Enabled: true, RootScopeID: authz.RootScopeID, CreatedAt: now, UpdatedAt: now}))
		must(t, st.UpsertExternalIdentity(ctx, domainid.ExternalIdentity{
			RealmID: "app", ProviderID: "github", Issuer: "https://github.com", Subject: "gh_alice",
			AccountID: "alice", Email: "alice@github.test", EmailVerified: true, CreatedAt: now,
		}))
		must(t, st.UpsertExternalIdentity(ctx, domainid.ExternalIdentity{
			RealmID: "app", ProviderID: "google", Issuer: "https://accounts.google.com", Subject: "gg_alice",
			AccountID: "alice", Email: "alice@gmail.test", EmailVerified: true, CreatedAt: now,
		}))
		must(t, st.UpsertExternalIdentity(ctx, domainid.ExternalIdentity{
			RealmID: "app", ProviderID: "github", Issuer: "https://github.com", Subject: "gh_bob",
			AccountID: "bob", Email: "bob@github.test", EmailVerified: true, CreatedAt: now,
		}))
		must(t, st.UpsertExternalIdentity(ctx, domainid.ExternalIdentity{
			RealmID: "other", ProviderID: "github", Issuer: "https://github.com", Subject: "gh_alice",
			AccountID: "alice", Email: "alice@other.test", EmailVerified: true, CreatedAt: now,
		}))

		linked, err := st.GetExternalIdentity(ctx, "app", "github", "https://github.com", "gh_alice")
		must(t, err)
		refresh := linked
		refresh.Email = "updated@github.test"
		refresh.CreatedAt = now.Add(time.Hour)
		must(t, st.UpsertExternalIdentity(ctx, refresh))
		refresh.AccountID = "bob"
		if err := st.UpsertExternalIdentity(ctx, refresh); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("implicit owner change = %v, want ErrConflict", err)
		}
		got, err := st.GetExternalIdentity(ctx, "app", "github", "https://github.com", "gh_alice")
		must(t, err)
		if got.AccountID != "alice" || got.Email != refresh.Email || !got.CreatedAt.Equal(linked.CreatedAt) {
			t.Fatalf("unexpected owner, profile, or creation time after refresh: %+v", got)
		}

		aliceExts, err := st.ListExternalIdentitiesByAccount(ctx, "app", "alice")
		if err != nil || len(aliceExts) != 2 || aliceExts[0].ProviderID != "github" || aliceExts[1].ProviderID != "google" {
			t.Fatalf("ListExternalIdentitiesByAccount(app, alice) = %+v, err=%v", aliceExts, err)
		}
		// Deleting another account's or another realm's external identity must fail closed.
		if err := st.DeleteExternalIdentity(ctx, "app", "bob", "github", "https://github.com", "gh_alice"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("cross-account DeleteExternalIdentity = %v, want ErrNotFound", err)
		}
		if err := st.DeleteExternalIdentity(ctx, "other", "alice", "google", "https://accounts.google.com", "gg_alice"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("cross-realm DeleteExternalIdentity = %v, want ErrNotFound", err)
		}
		// Deleting own identity removes only that tuple.
		must(t, st.DeleteExternalIdentity(ctx, "app", "alice", "github", "https://github.com", "gh_alice"))
		if _, err := st.GetExternalIdentity(ctx, "app", "github", "https://github.com", "gh_alice"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("deleted external identity still present: %v", err)
		}
		if _, err := st.GetExternalIdentity(ctx, "other", "github", "https://github.com", "gh_alice"); err != nil {
			t.Fatalf("other realm external identity affected: %v", err)
		}
		remaining, err := st.ListExternalIdentitiesByAccount(ctx, "app", "alice")
		if err != nil || len(remaining) != 1 || remaining[0].ProviderID != "google" {
			t.Fatalf("remaining external identities = %+v, err=%v", remaining, err)
		}
	})
	t.Run("PaginationExtremes", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		seedAccount(t, st)
		now := time.Now().UTC().Truncate(time.Millisecond)
		must(t, st.CreateAccount(ctx, domainid.Account{
			ID: "bob", RealmID: "app", Kind: domainid.AccountKindHuman,
			Username: "bob", Email: "bob@example.test", DisplayName: "Bob",
			AdminState: domainid.AccountAdminEnabled, CreatedAt: now, UpdatedAt: now,
		}))
		for _, tc := range []struct {
			name      string
			limit     int
			offset    int
			wantItems int
		}{
			{"max_limit_zero_offset", math.MaxInt, 0, 2},
			{"max_limit_nonzero_offset", math.MaxInt, 1, 1},
			{"one_limit_max_offset", 1, math.MaxInt, 0},
			{"max_limit_max_offset", math.MaxInt, math.MaxInt, 0},
			{"negative_limit_and_offset", -1, -5, 2},
			{"zero_limit_nonzero_offset", 0, 1, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				page, err := st.PageAccounts(ctx, store.AccountFilter{
					RealmID: "app",
					Limit:   tc.limit,
					Offset:  tc.offset,
				})
				if err != nil {
					t.Fatalf("PageAccounts(limit=%d, offset=%d): %v", tc.limit, tc.offset, err)
				}
				if page.Total != 2 || len(page.Items) != tc.wantItems {
					t.Fatalf("PageAccounts(limit=%d, offset=%d) = total %d len %d, want total 2 len %d",
						tc.limit, tc.offset, page.Total, len(page.Items), tc.wantItems)
				}
			})
		}
	})
	t.Run("ExpiredUsage", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		seedAccount(t, st)
		now := time.Now().UTC().Truncate(time.Millisecond)
		must(t, st.CreateSession(ctx, domainid.Session{ID: "s", RealmID: "app", AccountID: "alice", TokenHash: "session", ExpiresAt: now}))
		must(t, st.CreateCredential(ctx, domainid.Credential{ID: "c", RealmID: "app", AccountID: "alice", Type: domainid.CredentialTypePAT, SecretHash: "pat", ExpiresAt: &now}))
		must(t, st.TouchSession(ctx, "s", now, now))
		must(t, st.TouchCredentialUsage(ctx, "c", now, now))
		if s, err := st.GetSession(ctx, "app", "s"); err != nil || s.LastSeenAt != nil {
			t.Errorf("expired session usage changed: %v", err)
		}
		if c, err := st.GetCredential(ctx, "app", "c"); err != nil || c.LastUsedAt != nil {
			t.Errorf("expired credential usage changed: %v", err)
		}
	})
	t.Run("NestedPolicyRollback", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		before, err := st.PolicyVersion(ctx)
		if err != nil {
			t.Fatal(err)
		}
		abort := errors.New("abort")
		err = st.WithTx(ctx, func(tx store.Store) error {
			_, err := tx.WithPolicyTx(ctx, func(inner store.Store) error {
				if err := inner.UpsertRole(ctx, authz.PolicyRole{ID: "rolled-back", ScopeID: authz.RootScopeID, Name: "Rolled back"}); err != nil {
					return err
				}
				return abort
			})
			if !errors.Is(err, abort) {
				t.Fatalf("nested transaction error = %v", err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.GetRole(ctx, "rolled-back"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("aborted role persisted: %v", err)
		}
		if after, err := st.PolicyVersion(ctx); err != nil || after != before {
			t.Errorf("aborted revision persisted: %d -> %d, err=%v", before, after, err)
		}
	})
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
		bumped, err := st.BumpPolicyVersion(ctx)
		if err != nil || bumped <= v0 {
			t.Errorf("first BumpPolicyVersion: v0=%d bumped=%d err=%v", v0, bumped, err)
		}
		v1, err := st.WithPolicyTx(ctx, func(store.Store) error { return nil })
		if err != nil || v1 <= bumped {
			t.Fatalf("WithPolicyTx: bumped=%d v1=%d err=%v", bumped, v1, err)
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
			return tx.UpsertRole(ctx, authz.PolicyRole{ID: "role_f", ScopeID: authz.RootScopeID, Name: "Fence", Rules: map[string]authz.Effect{"app:read": authz.EffectAllow}})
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
		if err := st.SetAccountLoginAttempts(ctx, "r1", "acc1", 2, &now, nil); err != nil {
			t.Fatal(err)
		}
		locked, err = st.LockAccountForLogin(ctx, "r1", "alice")
		if err != nil || locked.FailedLoginAttempts != 2 || locked.LastLoginFailureAt == nil || !locked.LastLoginFailureAt.Equal(now) {
			t.Errorf("login failure state not preserved: %v", err)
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
		if c, err := st.GetCredentialBySecretHash(ctx, domainid.CredentialTypePAT, "hash_pat_1"); err != nil || c.ID != "cred1" || c.SecretHash != "hash_pat_1" {
			t.Errorf("credential hash lookup: %v", err)
		}
		if s, err := st.GetSessionByTokenHash(ctx, "hash_sess_1"); err != nil || s.ID != "sess1" || s.TokenHash != "hash_sess_1" {
			t.Errorf("session hash lookup: %v", err)
		}
		inv := domainid.Invitation{ID: "inv1", RealmID: "r1", ScopeID: "org2", Email: "bob@example.test", TokenHash: "hash_inv_1", RoleDigest: "digest", InvitedBy: "acc1", MaxUses: 1, Status: domainid.InvitationPending, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := st.CreateInvitation(ctx, inv); err != nil {
			t.Fatal(err)
		}
		if got, err := st.GetInvitationByTokenHash(ctx, inv.TokenHash); err != nil || got.ID != inv.ID || got.RoleDigest != inv.RoleDigest || got.TokenHash != inv.TokenHash {
			t.Errorf("invitation hash lookup or role digest: %v", err)
		}
		if err := st.ConsumeInvitation(ctx, inv, now); err != nil {
			t.Fatal(err)
		}
		if err := st.ConsumeInvitation(ctx, inv, now); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("second ConsumeInvitation = %v, want ErrConflict", err)
		}
		// Client + OAuth AuthCode single-use consume.
		if err := st.CreateClient(ctx, domainid.Client{ID: "cli1", RealmID: "r1", Name: "Web", Kind: domainid.ClientKindWeb, SecretHash: "client_hash", Enabled: true, WorkloadSPIFFEURI: "spiffe://example.test/ns/app/sa/gw", AllowedPermissions: []string{"app:*"}, Revision: 1, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if cli, err := st.GetClientBySPIFFEURI(ctx, "spiffe://example.test/ns/app/sa/gw"); err != nil || cli.ID != "cli1" || cli.SecretHash != "client_hash" {
			t.Errorf("client lookup or secret hash: %v", err)
		}
		if err := st.UpsertIdentityProvider(ctx, domainid.IdentityProvider{RealmID: "r1", ID: "provider", Kind: domainid.IdPKindOIDC, ConfigCipher: "cipher"}); err != nil {
			t.Fatal(err)
		}
		if p, err := st.GetIdentityProvider(ctx, "r1", "provider"); err != nil || p.ConfigCipher != "cipher" {
			t.Errorf("IdP config not preserved: %v", err)
		}
		if err := st.CreateOAuthAuthCode(ctx, domainid.OAuthAuthCode{CodeHash: "code_h1", RealmID: "r1", ClientID: "cli1", AccountID: "acc1", ExpiresAt: now.Add(time.Minute), CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if code, err := st.ConsumeOAuthAuthCode(ctx, "code_h1", now); err != nil || code.CodeHash != "code_h1" {
			t.Errorf("authorization code hash not preserved: %v", err)
		}
		if _, err := st.ConsumeOAuthAuthCode(ctx, "code_h1", now); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("second ConsumeOAuthAuthCode = %v", err)
		}
		if err := st.CreateOAuthAccessToken(ctx, domainid.OAuthAccessToken{TokenHash: "access_h1", RealmID: "r1", ClientID: "cli1", AccountID: "acc1", ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if tok, err := st.GetOAuthAccessToken(ctx, "access_h1"); err != nil || tok.TokenHash != "access_h1" {
			t.Errorf("access token hash not preserved: %v", err)
		}
		// Policy Role, Binding, Grant (including ConstraintJSON round-trip).
		if err := st.UpsertRole(ctx, authz.PolicyRole{ID: "role1", RealmID: "r1", ScopeID: "org2", Name: "Reader", Rules: map[string]authz.Effect{"app:doc.read": authz.EffectAllow}, CreatedAt: now, UpdatedAt: now}); err != nil {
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
		if p, err := st.PageAudits(ctx, store.AuditEventFilter{RealmID: "r1", Limit: 10}); err != nil || p.Total != 1 {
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
