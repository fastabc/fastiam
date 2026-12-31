package sqlitetest_test

import (
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	gormstore "github.com/fastabc/fastiam/store/gorm"
)

func TestGORMRejectsEmptyRealmIDIsolationAndSnapshotWrites(t *testing.T) {
	ctx := t.Context()
	st := openTestSQLite(t, store.TableOptions{}, 1)
	now := time.Now().UTC()

	if err := st.CreateScopeNode(ctx, authz.ScopeNode{ID: authz.RootScopeID, Kind: "platform", Slug: "root", Name: "Root"}); err != nil && !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	if err := st.CreateRealm(ctx, domainid.Realm{
		ID: "r1", Name: "R1", Enabled: true, RootScopeID: authz.RootScopeID,
		Boundary: []string{"app:items.read"}, AuthPolicy: domainid.DefaultAuthPolicy(),
		SessionPolicy: domainid.DefaultSessionPolicy("r1", "/"),
	}); err != nil {
		t.Fatal(err)
	}
	acc := domainid.Account{ID: "acc_1", RealmID: "r1", Kind: domainid.AccountKindHuman, Email: "a@r1.test", DisplayName: "A"}
	if err := st.CreateAccount(ctx, acc); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGroup(ctx, domainid.Group{ID: "grp_1", RealmID: "r1", ScopeID: authz.RootScopeID, Name: "G1"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCredential(ctx, domainid.Credential{ID: "cred_1", RealmID: "r1", AccountID: "acc_1", Type: domainid.CredentialTypePAT, SecretHash: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, domainid.Session{ID: "sess_1", RealmID: "r1", AccountID: "acc_1", TokenHash: "th1", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateInvitation(ctx, domainid.Invitation{
		ID: "inv_open", RealmID: "r1", ScopeID: authz.RootScopeID, Email: "open@r1.test",
		TokenHash: "ih1", InvitedBy: "acc_1", MaxUses: 1, Status: domainid.InvitationPending,
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Empty realmID must NEVER match or mutate records in realm "r1".
	if _, err := st.GetGroup(ctx, "", "grp_1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetGroup empty realmID = %v, want ErrNotFound", err)
	}
	if err := st.UpdateAccount(ctx, domainid.Account{ID: "acc_1", RealmID: "", Email: "hacked@r1.test"}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("UpdateAccount empty realmID = %v, want ErrNotFound", err)
	}
	if _, err := st.GetCredential(ctx, "", "cred_1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetCredential empty realmID = %v, want ErrNotFound", err)
	}
	if creds, err := st.ListCredentials(ctx, "", "acc_1", ""); err != nil || len(creds) != 0 {
		t.Fatalf("ListCredentials empty realmID = %d err=%v, want 0", len(creds), err)
	}
	if err := st.RevokeCredential(ctx, "", "cred_1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("RevokeCredential empty realmID = %v, want ErrNotFound", err)
	}
	if err := st.DeleteCredential(ctx, "", "cred_1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("DeleteCredential empty realmID = %v, want ErrNotFound", err)
	}
	if _, err := st.GetSession(ctx, "", "sess_1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetSession empty realmID = %v, want ErrNotFound", err)
	}
	if sessList, err := st.ListAccountSessions(ctx, "", "acc_1"); err != nil || len(sessList) != 0 {
		t.Fatalf("ListAccountSessions empty realmID = %d err=%v, want 0", len(sessList), err)
	}
	if err := st.RevokeSession(ctx, "", "sess_1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("RevokeSession empty realmID = %v, want ErrNotFound", err)
	}
	if _, err := st.GetInvitation(ctx, "", "inv_open"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetInvitation empty realmID = %v, want ErrNotFound", err)
	}

	// Empty accountID + empty email must NOT wipe open email invitations.
	if n, err := st.RevokePendingAccountInvitations(ctx, "r1", "", "", now); err != nil || n != 0 {
		t.Fatalf("RevokePendingAccountInvitations empty args revoked %d err=%v", n, err)
	}
	if inv, err := st.GetInvitation(ctx, "r1", "inv_open"); err != nil || inv.Status != domainid.InvitationPending {
		t.Fatalf("open invitation was unexpectedly mutated: %+v err=%v", inv, err)
	}

	// Read-only WithSnapshot must refuse WithTx upgrade and LockAccountForLogin with store.ErrReadOnlySnapshot.
	if err := st.WithSnapshot(ctx, func(snap store.Store) error {
		if _, err := snap.LockAccountForLogin(ctx, "r1", "a@r1.test"); !errors.Is(err, store.ErrReadOnlySnapshot) {
			t.Errorf("LockAccountForLogin in snapshot = %v, want ErrReadOnlySnapshot", err)
		}
		if err := snap.WithTx(ctx, func(store.Store) error { return nil }); !errors.Is(err, store.ErrReadOnlySnapshot) {
			t.Errorf("WithTx in snapshot = %v, want ErrReadOnlySnapshot", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithSnapshot: %v", err)
	}
}

func TestSQLiteFailedRollbackDiscardsPinnedConnection(t *testing.T) {
	st := openTestSQLite(t, store.TableOptions{}, 1)
	ctx := t.Context()
	// TEMP objects identify this physical connection. A real constraint
	// can cause SQLite itself to roll back before FastIAM does its cleanup.
	db := st.DB().WithContext(ctx)
	if err := db.Exec("CREATE TEMP TABLE conn_marker(id INTEGER PRIMARY KEY)").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO conn_marker VALUES (1)").Error; err != nil {
		t.Fatal(err)
	}
	var cause error
	err := st.WithTx(ctx, func(tx store.Store) error {
		cause = tx.(*gormstore.Store).DB().Exec("INSERT OR ROLLBACK INTO conn_marker VALUES (1)").Error
		return cause
	})
	if cause == nil || !errors.Is(err, cause) {
		t.Fatalf("lost original transaction error: %v (cause %v)", err, cause)
	}
	var remaining int
	if err := db.Raw("SELECT count(*) FROM sqlite_temp_master WHERE name='conn_marker'").Scan(&remaining).Error; err != nil || remaining != 0 {
		t.Fatalf("uncertain connection reused: temp tables=%d err=%v", remaining, err)
	}
	if err := st.WithTx(ctx, func(store.Store) error { return nil }); err != nil {
		t.Fatalf("fresh write transaction: %v", err)
	}
}
