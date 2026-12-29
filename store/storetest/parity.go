package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
)

func checkParityMatrix(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Helper()

	t.Run("ReadOnlySnapshotRejectsWrites", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		seedAccount(t, st)
		check := func(snap store.Store) error {
			if err := snap.WithTx(ctx, func(store.Store) error { return nil }); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("WithTx in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			if _, err := snap.WithPolicyTx(ctx, func(store.Store) error { return nil }); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("WithPolicyTx in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			if _, err := snap.LockAccountForLogin(ctx, "app", "alice@example.test"); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("LockAccountForLogin in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			if err := snap.AppendAudit(ctx, domainaudit.Event{ID: "snapshot-write", RealmID: "app", OccurredAt: time.Now().UTC()}); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("AppendAudit in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			// F08: empty-table Prune* and empty-arg Revoke* must fail with ErrReadOnlySnapshot.
			past := time.Now().UTC().Add(-time.Hour)
			if _, err := snap.PruneAudits(ctx, past); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("PruneAudits in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			if _, err := snap.PruneLoginEvents(ctx, past); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("PruneLoginEvents in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			if err := snap.PruneExpiredSessions(ctx, past); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("PruneExpiredSessions in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			if _, err := snap.PruneExpiredAuthTokens(ctx, past); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("PruneExpiredAuthTokens in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			if _, err := snap.PruneExpiredInvitations(ctx, past); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("PruneExpiredInvitations in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			if _, err := snap.RevokePendingAccountInvitations(ctx, "app", "", "", past); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("RevokePendingAccountInvitations in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			if err := snap.CreateRealm(ctx, domainid.Realm{ID: "app", Name: "Dup"}); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("CreateRealm in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			if err := snap.DeleteRole(ctx, "missing-role"); !errors.Is(err, store.ErrReadOnlySnapshot) {
				t.Errorf("DeleteRole in snapshot = %v, want ErrReadOnlySnapshot", err)
			}
			return nil
		}
		must(t, st.WithSnapshot(ctx, check))
		must(t, st.WithTx(ctx, func(tx store.Store) error {
			if err := tx.WithSnapshot(ctx, check); err != nil {
				return err
			}
			// The read-only view must not downgrade the outer writer.
			return tx.AppendAudit(ctx, domainaudit.Event{ID: "outer-write", RealmID: "app", OccurredAt: time.Now().UTC()})
		}))
		page, err := st.PageAudits(ctx, store.AuditEventFilter{RealmID: "app"})
		must(t, err)
		if len(page.Items) != 1 || page.Items[0].ID != "outer-write" {
			t.Fatalf("unexpected persisted audit rows: %+v", page.Items)
		}
	})

	t.Run("AuditEventIPFilter", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		now := time.Now().UTC()
		must(t, st.AppendAudit(ctx, domainaudit.Event{ID: "ip-a", RealmID: "app", IP: "198.51.100.1", OccurredAt: now}))
		must(t, st.AppendAudit(ctx, domainaudit.Event{ID: "ip-b", RealmID: "app", IP: "198.51.100.10", OccurredAt: now.Add(time.Second)}))
		page, err := st.PageAudits(ctx, store.AuditEventFilter{RealmID: "app", IP: "198.51.100.1"})
		must(t, err)
		if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != "ip-a" {
			t.Fatalf("AuditEventFilter.IP must match exact IP: total=%d items=%+v", page.Total, page.Items)
		}
	})

	t.Run("SnapshotCancellation", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		check := func(tx store.Store) {
			snapshotCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			err := tx.WithSnapshot(snapshotCtx, func(store.Store) error {
				cancel()
				return nil
			})
			if !errors.Is(err, context.Canceled) {
				t.Errorf("canceled successful snapshot returned %v, want context.Canceled", err)
			}
		}
		check(st)
		must(t, st.WithTx(ctx, func(tx store.Store) error {
			check(tx)
			return nil
		}))
	})

	t.Run("CanceledSavepointRollback", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		before, err := st.PolicyVersion(ctx)
		must(t, err)
		must(t, st.WithTx(ctx, func(outer store.Store) error {
			child, cancel := context.WithCancel(ctx)
			defer cancel()
			rev, err := outer.WithPolicyTx(child, func(inner store.Store) error {
				if err := inner.AppendAudit(child, domainaudit.Event{ID: "discarded", RealmID: "app"}); err != nil {
					return err
				}
				cancel()
				return nil
			})
			if !errors.Is(err, context.Canceled) || rev != 0 {
				t.Fatalf("canceled savepoint returned (%d, %v)", rev, err)
			}
			return outer.AppendAudit(ctx, domainaudit.Event{ID: "kept", RealmID: "app"})
		}))
		after, err := st.PolicyVersion(ctx)
		must(t, err)
		page, err := st.PageAudits(ctx, store.AuditEventFilter{RealmID: "app"})
		must(t, err)
		if after != before || len(page.Items) != 1 || page.Items[0].ID != "kept" {
			t.Fatalf("canceled savepoint persisted: revision %d -> %d, audits=%v", before, after, page.Items)
		}
	})

	t.Run("PolicyFenceAfterRolledBackBump", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		base, err := st.PolicyVersion(ctx)
		must(t, err)
		discard := errors.New("discard savepoint")
		rev, err := st.WithPolicyFence(ctx, func(tx store.Store) error {
			if _, err := tx.WithPolicyTx(ctx, func(store.Store) error { return discard }); !errors.Is(err, discard) {
				t.Fatalf("nested rollback returned %v, want %v", err, discard)
			}
			return tx.UpsertRole(ctx, authz.PolicyRole{ID: "kept-role", ScopeID: authz.RootScopeID, Name: "Kept"})
		})
		must(t, err)
		committed, err := st.PolicyVersion(ctx)
		must(t, err)
		if rev != base+1 || committed != rev {
			t.Fatalf("policy fence after savepoint rollback: base=%d receipt=%d stored=%d", base, rev, committed)
		}
	})

	t.Run("NestedPolicyRevisionReceipt", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		for _, tc := range []struct {
			name  string
			write func(context.Context, func(store.Store) error) (int64, error)
		}{
			{"PolicyTx", st.WithPolicyTx},
			{"PolicyFence", st.WithPolicyFence},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rev, err := tc.write(ctx, func(tx store.Store) error {
					_, err := tx.BumpPolicyVersion(ctx)
					return err
				})
				must(t, err)
				committed, err := st.PolicyVersion(ctx)
				must(t, err)
				if rev != committed {
					t.Fatalf("revision receipt %d, committed revision %d", rev, committed)
				}
			})
		}
	})

	t.Run("ClientDeleteCascadesAndPasswordResetSupersedes", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		seedAccount(t, st)
		now := time.Now().UTC().Truncate(time.Millisecond)

		must(t, st.CreateClient(ctx, domainid.Client{ID: "c1", RealmID: "app", Name: "C1", Kind: domainid.ClientKindWeb, Enabled: true, CreatedAt: now, UpdatedAt: now}))
		must(t, st.CreateOAuthAuthCode(ctx, domainid.OAuthAuthCode{CodeHash: "ch_1", RealmID: "app", ClientID: "c1", AccountID: "alice", ExpiresAt: now.Add(time.Hour), CreatedAt: now}))
		must(t, st.CreateOAuthAccessToken(ctx, domainid.OAuthAccessToken{TokenHash: "at_1", RealmID: "app", ClientID: "c1", AccountID: "alice", ExpiresAt: now.Add(time.Hour), CreatedAt: now}))
		must(t, st.DeleteClient(ctx, "app", "c1"))
		if _, err := st.ConsumeOAuthAuthCode(ctx, "ch_1", now); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("client auth code survived DeleteClient: %v", err)
		}
		if _, err := st.GetOAuthAccessToken(ctx, "at_1"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("client access token survived DeleteClient: %v", err)
		}

		// PutPasswordReset supersedes prior resets for the same account.
		must(t, st.PutPasswordReset(ctx, domainid.PasswordReset{RealmID: "app", AccountID: "alice", TokenHash: "rst_old", ExpiresAt: now.Add(time.Hour), CreatedAt: now}))
		must(t, st.PutPasswordReset(ctx, domainid.PasswordReset{RealmID: "app", AccountID: "alice", TokenHash: "rst_new", ExpiresAt: now.Add(time.Hour), CreatedAt: now}))
		if _, err := st.ConsumePasswordReset(ctx, "app", "rst_old", now); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("old password reset survived supersede: %v", err)
		}
		if accID, err := st.ConsumePasswordReset(ctx, "app", "rst_new", now); err != nil || accID != "alice" {
			t.Fatalf("new password reset consume = (%q, %v)", accID, err)
		}
	})

	t.Run("DeleteRealmChecksAuthTokensAndExternalIDs", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		now := time.Now().UTC().Truncate(time.Millisecond)
		must(t, st.CreateRealm(ctx, domainid.Realm{ID: "r_dep", Name: "Dep", Enabled: true, RootScopeID: authz.RootScopeID, CreatedAt: now, UpdatedAt: now}))
		must(t, st.UpsertExternalIdentity(ctx, domainid.ExternalIdentity{
			RealmID: "r_dep", ProviderID: "github", Issuer: "https://github.com", Subject: "s1", AccountID: "acc_orphan", CreatedAt: now,
		}))
		if err := st.DeleteRealm(ctx, "r_dep"); !errors.Is(err, store.ErrRealmNotEmpty) {
			t.Fatalf("DeleteRealm with extID = %v, want ErrRealmNotEmpty", err)
		}
		must(t, st.DeleteExternalIdentity(ctx, "r_dep", "acc_orphan", "github", "https://github.com", "s1"))

		// Active access token blocks DeleteRealm; expired token is cleaned up automatically.
		must(t, st.CreateOAuthAccessToken(ctx, domainid.OAuthAccessToken{
			TokenHash: "live_tok", RealmID: "r_dep", ClientID: "c", AccountID: "a", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}))
		if err := st.DeleteRealm(ctx, "r_dep"); !errors.Is(err, store.ErrRealmNotEmpty) {
			t.Fatalf("DeleteRealm with live access token = %v, want ErrRealmNotEmpty", err)
		}
		must(t, st.CreateRealm(ctx, domainid.Realm{ID: "r_exp", Name: "Exp", Enabled: true, RootScopeID: authz.RootScopeID, CreatedAt: now, UpdatedAt: now}))
		must(t, st.CreateOAuthAccessToken(ctx, domainid.OAuthAccessToken{
			TokenHash: "exp_tok", RealmID: "r_exp", ClientID: "c", AccountID: "a", ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour),
		}))
		if err := st.DeleteRealm(ctx, "r_exp"); err != nil {
			t.Fatalf("DeleteRealm with only expired token failed: %v", err)
		}
	})

	t.Run("ScopeTreeUpdateLockRestoreEpochAndPurgeCascade", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		seedAccount(t, st)
		now := time.Now().UTC().Truncate(time.Millisecond)

		must(t, st.CreateScopeNode(ctx, authz.ScopeNode{ID: "org_p", ParentID: authz.RootScopeID, Kind: "org", Slug: "org-p", Name: "Org P", CreatedAt: now}))
		must(t, st.CreateScopeNode(ctx, authz.ScopeNode{ID: "child_old", ParentID: "org_p", Kind: "project", Slug: "c-old", Name: "Old Child", CreatedAt: now}))
		must(t, st.CreateScopeNode(ctx, authz.ScopeNode{ID: "child_live", ParentID: "org_p", Kind: "project", Slug: "c-live", Name: "Live Child", CreatedAt: now}))

		// UpdateScopeNode must NOT mutate structural ParentID/Path/Depth.
		must(t, st.UpdateScopeNode(ctx, authz.ScopeNode{ID: "child_live", ParentID: authz.RootScopeID, Path: "/corrupted", Depth: 99, Kind: "project", Slug: "c-live", Name: "Renamed"}))
		gotLive, err := st.GetScopeNode(ctx, "child_live")
		must(t, err)
		if gotLive.ParentID != "org_p" || gotLive.Path != "/root/org_p/child_live" || gotLive.Depth != 2 || gotLive.Name != "Renamed" {
			t.Fatalf("UpdateScopeNode corrupted topology: %+v", gotLive)
		}

		// ListScopeNodes trims trailing slash on RootPath.
		nodes, err := st.ListScopeNodes(ctx, store.ScopeFilter{RootPath: "/root/org_p/"})
		must(t, err)
		if len(nodes) != 3 {
			t.Fatalf("ListScopeNodes trailing slash len = %d, want 3", len(nodes))
		}

		// PurgeScopeNode on a live node must fail with domain.ErrConflict.
		if err := st.PurgeScopeNode(ctx, "org_p"); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("PurgeScopeNode live = %v, want ErrConflict", err)
		}

		// Soft-delete child_old BEFORE org_p: restoring org_p must NOT resurrect child_old!
		must(t, st.SoftDeleteScopeNode(ctx, "child_old"))
		if err := st.UpdateScopeNode(ctx, authz.ScopeNode{ID: "child_old", Kind: "project", Slug: "c-old", Name: "MutatedDeleted"}); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("UpdateScopeNode deleted = %v, want ErrNotFound", err)
		}
		must(t, st.SoftDeleteScopeNode(ctx, "org_p"))
		must(t, st.RestoreScopeNode(ctx, "org_p"))
		if _, err := st.GetScopeNode(ctx, "child_live"); err != nil {
			t.Fatalf("child_live not restored with org_p: %v", err)
		}
		if _, err := st.GetScopeNode(ctx, "child_old"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("earlier independently deleted child_old was resurrected: %v", err)
		}

		// Seed resources under org_p, soft-delete, purge, and verify full cascade (preserving BuiltIn role).
		must(t, st.CreateGroup(ctx, domainid.Group{ID: "g_p", RealmID: "app", ScopeID: "org_p", Name: "GP", MemberIDs: []string{"alice"}}))
		must(t, st.UpsertRole(ctx, authz.PolicyRole{ID: "r_custom", RealmID: "app", ScopeID: "org_p", Name: "Custom", BuiltIn: false}))
		must(t, st.UpsertRole(ctx, authz.PolicyRole{ID: "r_builtin", RealmID: "app", ScopeID: "org_p", Name: "BuiltIn", BuiltIn: true}))
		must(t, st.CreateBinding(ctx, authz.PolicyBinding{ID: "b_p", RealmID: "app", ScopeID: "org_p", SubjectType: authz.SubjectTypeAccount, SubjectID: "alice", RoleID: "r_custom"}))
		must(t, st.CreateGrant(ctx, authz.ResourceGrant{ID: "gr_p", RealmID: "app", ScopeID: "org_p", ResourceType: "doc", ResourceID: "d1", SubjectType: authz.SubjectTypeAccount, SubjectID: "alice", Action: "app:doc.read", Effect: authz.EffectAllow}))
		must(t, st.CreateCredential(ctx, domainid.Credential{ID: "cr_p", RealmID: "app", AccountID: "alice", Type: domainid.CredentialTypePAT, SecretHash: "h_cr_p", ScopeID: "org_p"}))
		must(t, st.CreateInvitation(ctx, domainid.Invitation{ID: "inv_p", RealmID: "app", ScopeID: "org_p", Email: "p@example.test", TokenHash: "h_inv_p", InvitedBy: "alice", MaxUses: 1, Status: domainid.InvitationPending, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}))

		must(t, st.SoftDeleteScopeNode(ctx, "org_p"))
		must(t, st.PurgeScopeNode(ctx, "org_p"))

		if _, err := st.GetGroup(ctx, "app", "g_p"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("group survived PurgeScopeNode: %v", err)
		}
		if _, err := st.GetRole(ctx, "r_custom"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("custom role survived PurgeScopeNode: %v", err)
		}
		if _, err := st.GetRole(ctx, "r_builtin"); err != nil {
			t.Errorf("built-in role removed by PurgeScopeNode: %v", err)
		}
		if _, err := st.GetBinding(ctx, "b_p"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("binding survived PurgeScopeNode: %v", err)
		}
		if _, err := st.GetGrant(ctx, "gr_p"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("grant survived PurgeScopeNode: %v", err)
		}
		if _, err := st.GetCredential(ctx, "app", "cr_p"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("scoped credential survived PurgeScopeNode: %v", err)
		}
		if _, err := st.GetInvitation(ctx, "app", "inv_p"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("invitation survived PurgeScopeNode: %v", err)
		}
	})

	t.Run("AuthTokensDirectoryInvitationsAndAuditParity", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		seedAccount(t, st)
		now := time.Now().UTC().Truncate(time.Millisecond)

		// SetAccountLastLogin resets failed attempts and lock.
		lockUntil := now.Add(time.Hour)
		must(t, st.SetAccountLoginAttempts(ctx, "app", "alice", 5, &now, &lockUntil))
		must(t, st.SetAccountLastLogin(ctx, "app", "alice", now.Add(time.Second), "127.0.0.1", "password"))
		acc, err := st.GetAccount(ctx, "app", "alice")
		must(t, err)
		if acc.FailedLoginAttempts != 0 || acc.LockedUntil != nil {
			t.Fatalf("SetAccountLastLogin did not clear failures/lock: %+v", acc)
		}

		// RemoveGroupMember on non-member returns ErrNotFound.
		must(t, st.CreateGroup(ctx, domainid.Group{ID: "g1", RealmID: "app", ScopeID: authz.RootScopeID, Name: "G1"}))
		if err := st.RemoveGroupMember(ctx, "app", "g1", "alice"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("RemoveGroupMember non-member = %v, want ErrNotFound", err)
		}

		// AuthTokenStore RevokeAccountAuthTokens & PruneExpiredAuthTokens.
		must(t, st.PutPasswordReset(ctx, domainid.PasswordReset{RealmID: "app", AccountID: "alice", TokenHash: "pr_1", ExpiresAt: now.Add(time.Hour), CreatedAt: now}))
		must(t, st.CreateOAuthAuthCode(ctx, domainid.OAuthAuthCode{CodeHash: "ac_1", RealmID: "app", ClientID: "c", AccountID: "alice", ExpiresAt: now.Add(time.Hour), CreatedAt: now}))
		must(t, st.CreateOAuthAccessToken(ctx, domainid.OAuthAccessToken{TokenHash: "at_live", RealmID: "app", ClientID: "c", AccountID: "alice", ExpiresAt: now.Add(time.Hour), CreatedAt: now}))
		if n, err := st.RevokeAccountAuthTokens(ctx, "app", "alice"); err != nil || n != 3 {
			t.Fatalf("RevokeAccountAuthTokens = (%d, %v), want (3, nil)", n, err)
		}
		must(t, st.CreateOAuthAuthCode(ctx, domainid.OAuthAuthCode{CodeHash: "ac_exp", RealmID: "app", ClientID: "c", AccountID: "alice", ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour)}))
		must(t, st.CreateOAuthAccessToken(ctx, domainid.OAuthAccessToken{TokenHash: "at_exp", RealmID: "app", ClientID: "c", AccountID: "alice", ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour)}))
		if n, err := st.PruneExpiredAuthTokens(ctx, now); err != nil || n != 2 {
			t.Fatalf("PruneExpiredAuthTokens = (%d, %v), want (2, nil)", n, err)
		}

		// Invitation ordering (IssuedAt DESC, ID ASC), expired status normalization, and targeted revocation.
		must(t, st.CreateInvitation(ctx, domainid.Invitation{ID: "inv_older", RealmID: "app", ScopeID: authz.RootScopeID, Email: "x@example.test", TokenHash: "th_old", InvitedBy: "alice", MaxUses: 1, Status: domainid.InvitationPending, IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)}))
		must(t, st.CreateInvitation(ctx, domainid.Invitation{ID: "inv_newer", RealmID: "app", ScopeID: authz.RootScopeID, Email: "alice@example.test", TokenHash: "th_new", InvitedBy: "alice", MaxUses: 1, Status: domainid.InvitationPending, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}))
		must(t, st.CreateInvitation(ctx, domainid.Invitation{ID: "inv_other_acc", RealmID: "app", ScopeID: authz.RootScopeID, AccountID: "bob", Email: "alice@example.test", TokenHash: "th_bob", InvitedBy: "alice", MaxUses: 1, Status: domainid.InvitationPending, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}))
		page, err := st.PageInvitations(ctx, store.InvitationFilter{RealmID: "app", Limit: 10}, now)
		must(t, err)
		if page.Total != 3 || page.Items[0].ID != "inv_newer" || page.Items[2].ID != "inv_older" || page.Items[2].Status != domainid.InvitationExpired {
			t.Fatalf("PageInvitations order/status mismatch: %+v", page.Items)
		}
		if n, err := st.RevokePendingAccountInvitations(ctx, "app", "", "alice@example.test", now); err != nil || n != 1 {
			t.Fatalf("RevokePendingAccountInvitations(email only) = (%d, %v), want (1, nil)", n, err)
		}
		if bobInv, err := st.GetInvitation(ctx, "app", "inv_other_acc"); err != nil || bobInv.Status != domainid.InvitationPending {
			t.Fatalf("other account's targeted invitation was revoked: %+v err=%v", bobInv, err)
		}

		// Audit & LoginEvent inclusive Until boundary.
		tExact := now.Truncate(time.Second)
		must(t, st.AppendAudit(ctx, domainaudit.Event{ID: "a_exact", OccurredAt: tExact, RealmID: "app", ActorID: "alice", ActorName: "Alice", ScopeID: authz.RootScopeID, Action: "iam.test", Result: domainaudit.OutcomeSuccess}))
		must(t, st.AppendLoginEvent(ctx, domainaudit.LoginEvent{ID: "l_exact", OccurredAt: tExact, RealmID: "app", AccountID: "alice", Method: "password", Result: domainaudit.LoginOutcomeSuccess}))
		if ap, err := st.PageAudits(ctx, store.AuditEventFilter{RealmID: "app", Until: &tExact, Limit: 10}); err != nil || ap.Total != 1 {
			t.Fatalf("PageAudits inclusive Until = %+v err=%v", ap, err)
		}
		if lp, err := st.PageLoginEvents(ctx, store.LoginEventFilter{RealmID: "app", Until: &tExact, Limit: 10}); err != nil || lp.Total != 1 {
			t.Fatalf("PageLoginEvents inclusive Until = %+v err=%v", lp, err)
		}
	})

	t.Run("F08ImmutableRoleCredentialUniqueAndMoveSoftDeleted", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		seedAccount(t, st)
		now := time.Now().UTC().Truncate(time.Millisecond)

		// UpsertRole must reject changing immutable RealmID/ScopeID/BuiltIn/SystemRealmOnly.
		must(t, st.UpsertRole(ctx, authz.PolicyRole{
			ID: "r_imm", RealmID: "app", ScopeID: authz.RootScopeID, Name: "Orig",
			Rules: map[string]authz.Effect{"app:doc.read": authz.EffectAllow}, CreatedAt: now, UpdatedAt: now,
		}))
		for _, mut := range []authz.PolicyRole{
			{ID: "r_imm", RealmID: "other", ScopeID: authz.RootScopeID, Name: "CrossRealm"},
			{ID: "r_imm", RealmID: "app", ScopeID: "other_scope", Name: "ChangeScope"},
			{ID: "r_imm", RealmID: "app", ScopeID: authz.RootScopeID, BuiltIn: true, Name: "FlipBuiltIn"},
			{ID: "r_imm", RealmID: "app", ScopeID: authz.RootScopeID, SystemRealmOnly: true, Name: "FlipSys"},
		} {
			if err := st.UpsertRole(ctx, mut); !errors.Is(err, domain.ErrConflict) {
				t.Errorf("UpsertRole immutable change %+v = %v, want ErrConflict", mut, err)
			}
		}

		// UpsertCredential & UpdateCredential must enforce (Type, SecretHash) uniqueness.
		must(t, st.CreateCredential(ctx, domainid.Credential{ID: "c_a", RealmID: "app", AccountID: "alice", Type: domainid.CredentialTypePAT, SecretHash: "dup_hash_1", CreatedAt: now}))
		must(t, st.CreateCredential(ctx, domainid.Credential{ID: "c_b", RealmID: "app", AccountID: "alice", Type: domainid.CredentialTypePAT, SecretHash: "uniq_hash_2", CreatedAt: now}))
		if err := st.UpsertCredential(ctx, domainid.Credential{ID: "c_c", RealmID: "app", AccountID: "alice", Type: domainid.CredentialTypePAT, SecretHash: "dup_hash_1", CreatedAt: now}); !errors.Is(err, domain.ErrConflict) {
			t.Errorf("UpsertCredential duplicate token hash = %v, want ErrConflict", err)
		}
		if err := st.UpdateCredential(ctx, domainid.Credential{ID: "c_b", RealmID: "app", AccountID: "alice", Type: domainid.CredentialTypePAT, SecretHash: "dup_hash_1"}); !errors.Is(err, domain.ErrConflict) {
			t.Errorf("UpdateCredential duplicate token hash = %v, want ErrConflict", err)
		}
		// A normal upsert updates by primary key without replacing creation
		// time or another row. It must also clear optional fields on request.
		must(t, st.UpsertCredential(ctx, domainid.Credential{ID: "c_b", RealmID: "app", AccountID: "alice", Type: domainid.CredentialTypePAT, SecretHash: "uniq_hash_2", Name: "Renamed", CreatedAt: now.Add(time.Hour)}))
		got, err := st.GetCredential(ctx, "app", "c_b")
		must(t, err)
		if got.Name != "Renamed" || !got.CreatedAt.Equal(now) {
			t.Fatalf("credential upsert changed creation time or missed update: %+v", got)
		}
		must(t, st.UpsertCredential(ctx, domainid.Credential{ID: "c_b", RealmID: "app", AccountID: "alice", Type: domainid.CredentialTypePAT, SecretHash: "uniq_hash_2"}))
		got, err = st.GetCredential(ctx, "app", "c_b")
		must(t, err)
		if got.Name != "" || !got.CreatedAt.Equal(now) {
			t.Fatalf("credential upsert failed to clear optional field: %+v", got)
		}
		original, err := st.GetCredentialBySecretHash(ctx, domainid.CredentialTypePAT, "dup_hash_1")
		must(t, err)
		if original.ID != "c_a" {
			t.Fatalf("credential uniqueness check changed original row: %q", original.ID)
		}

		// MoveScopeSubtree must update soft-deleted descendants' path and depth.
		must(t, st.CreateScopeNode(ctx, authz.ScopeNode{ID: "mv_a", ParentID: authz.RootScopeID, Kind: "org", Slug: "mv-a", Name: "A", CreatedAt: now}))
		must(t, st.CreateScopeNode(ctx, authz.ScopeNode{ID: "mv_c", ParentID: authz.RootScopeID, Kind: "org", Slug: "mv-c", Name: "C", CreatedAt: now}))
		must(t, st.CreateScopeNode(ctx, authz.ScopeNode{ID: "mv_b", ParentID: "mv_a", Kind: "project", Slug: "mv-b", Name: "B", CreatedAt: now}))
		must(t, st.SoftDeleteScopeNode(ctx, "mv_b"))
		must(t, st.MoveScopeSubtree(ctx, "mv_a", "mv_c"))
		must(t, st.RestoreScopeNode(ctx, "mv_b"))
		gotB, err := st.GetScopeNode(ctx, "mv_b")
		must(t, err)
		if gotB.Path != "/root/mv_c/mv_a/mv_b" || gotB.Depth != 3 {
			t.Fatalf("restored soft-deleted child after parent move: path=%q depth=%d", gotB.Path, gotB.Depth)
		}
		sub, err := st.ListScopeNodes(ctx, store.ScopeFilter{RootPath: "/root/mv_c"})
		must(t, err)
		if len(sub) != 3 {
			t.Fatalf("ListScopeNodes(/root/mv_c) len=%d, want 3", len(sub))
		}
	})

	t.Run("F12SearchTrimExplicitExpiredAndDupScopes", func(t *testing.T) {
		ctx, st := t.Context(), newStore(t)
		seedAccount(t, st)
		now := time.Now().UTC().Truncate(time.Millisecond)
		must(t, st.AppendAudit(ctx, domainaudit.Event{ID: "trim_a", RealmID: "app", Action: "iam.trimtest", OccurredAt: now}))
		ap, err := st.PageAudits(ctx, store.AuditEventFilter{RealmID: "app", Search: "  trimtest  "})
		must(t, err)
		if ap.Total != 1 {
			t.Fatalf("PageAudits trimmed search total=%d, want 1", ap.Total)
		}
		must(t, st.CreateInvitation(ctx, domainid.Invitation{
			ID: "inv_exp_explicit", RealmID: "app", ScopeID: authz.RootScopeID, Email: "e@example.test",
			TokenHash: "th_exp_explicit", InvitedBy: "alice", MaxUses: 1,
			Status: domainid.InvitationExpired, IssuedAt: now, ExpiresAt: now.Add(time.Hour),
		}))
		ip, err := st.PageInvitations(ctx, store.InvitationFilter{RealmID: "app", Status: domainid.InvitationExpired, Limit: 10}, now)
		must(t, err)
		if ip.Total != 1 || ip.Items[0].ID != "inv_exp_explicit" {
			t.Fatalf("PageInvitations(InvitationExpired) = %+v, want inv_exp_explicit", ip.Items)
		}
		must(t, st.UpsertRole(ctx, authz.PolicyRole{
			ID: "r_dup_sc", RealmID: "app", ScopeID: authz.RootScopeID, Name: "DupScopeRole",
			Rules: map[string]authz.Effect{"app:doc.read": authz.EffectAllow}, CreatedAt: now, UpdatedAt: now,
		}))
		must(t, st.CreateBinding(ctx, authz.PolicyBinding{
			ID: "b_dup_sc", RealmID: "app", ScopeID: authz.RootScopeID,
			SubjectType: authz.SubjectTypeAccount, SubjectID: "alice", RoleID: "r_dup_sc", CreatedAt: now,
		}))
		bs, err := st.ListBindingsByScopes(ctx, "app", []string{authz.RootScopeID, authz.RootScopeID})
		must(t, err)
		if len(bs) != 1 {
			t.Fatalf("ListBindingsByScopes dup scopes len=%d, want 1", len(bs))
		}
		// Nested WithPolicyFence + WithPolicyTx must bump PolicyVersion exactly once.
		v0, err := st.PolicyVersion(ctx)
		must(t, err)
		rev, err := st.WithPolicyFence(ctx, func(tx store.Store) error {
			innerRev, err := tx.WithPolicyTx(ctx, func(store.Store) error { return nil })
			if err != nil {
				return err
			}
			if innerRev != v0+1 {
				t.Errorf("inner WithPolicyTx rev=%d, want %d", innerRev, v0+1)
			}
			return nil
		})
		must(t, err)
		v1, err := st.PolicyVersion(ctx)
		must(t, err)
		if rev != v0+1 || v1 != v0+1 {
			t.Fatalf("nested WithPolicyFence double-bumped: v0=%d rev=%d v1=%d", v0, rev, v1)
		}
	})
}
