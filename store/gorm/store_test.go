package gormstore_test

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/pdp/decision"
	"github.com/fastabc/fastiam/store"
	gormstore "github.com/fastabc/fastiam/store/gorm"
	"github.com/fastabc/fastiam/store/storetest"
	"github.com/glebarez/sqlite"
)

func openTestSQLite(t *testing.T, opts store.TableOptions, maxOpen int) *gormstore.Store {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "iam.sqlite") + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	st, err := gormstore.Open(sqlite.Open(dsn), gormstore.Options{
		Dialect:     gormstore.SQLite,
		Table:       opts,
		AutoMigrate: true,
		Owned:       true,
	})
	if err != nil {
		t.Fatalf("gormstore.Open: %v", err)
	}
	sqlDB, err := st.DB().DB()
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	if maxOpen > 0 {
		sqlDB.SetMaxOpenConns(maxOpen)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestGORMStoreConformanceDefaultPrefix(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store {
		return openTestSQLite(t, store.TableOptions{}, 1)
	})
}

func TestGORMStoreConformanceFastDashPrefix(t *testing.T) {
	opts := store.TableOptions{Prefix: "fd_"}
	st := openTestSQLite(t, opts, 1)

	// Re-running AutoMigrate must be idempotent.
	if err := st.AutoMigrate(context.Background()); err != nil {
		t.Fatalf("second AutoMigrate failed: %v", err)
	}

	want, err := gormstore.TableNames(opts)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := st.DB().Raw(`SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'fd_%' ORDER BY name ASC`).Scan(&got).Error; err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	if len(got) != 18 || !reflect.DeepEqual(got, want) {
		t.Fatalf("fd_* tables mismatch:\n got (%d): %v\nwant (%d): %v", len(got), got, len(want), want)
	}

	// Verify New(*gorm.DB, ...) shares ConnPool with an isolated prefixNamer.
	altOpts := store.TableOptions{Prefix: "alt_"}
	alt, err := gormstore.New(st.DB(), gormstore.Options{
		Dialect:     gormstore.SQLite,
		Table:       altOpts,
		AutoMigrate: true,
	})
	if err != nil {
		t.Fatalf("gormstore.New alt prefix: %v", err)
	}
	altWant, _ := gormstore.TableNames(altOpts)
	var altGot []string
	if err := alt.DB().Raw(`SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'alt_%' ORDER BY name ASC`).Scan(&altGot).Error; err != nil {
		t.Fatal(err)
	}
	if len(altGot) != 18 || !reflect.DeepEqual(altGot, altWant) {
		t.Fatalf("alt_* tables mismatch:\n got (%d): %v\nwant (%d): %v", len(altGot), altGot, len(altWant), altWant)
	}

	// Full 12-port conformance suite on fd_ prefix.
	storetest.Run(t, func(t *testing.T) store.Store {
		return openTestSQLite(t, opts, 1)
	})
}

func TestGORMStore_R6_SQLiteSingleConnPDPNoDeadlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st := openTestSQLite(t, store.TableOptions{}, 1)
	hasher := password.PBKDF2Hasher{Iterations: 1000}
	rt, err := fastiam.NewMultiRealm(st, fastiam.MultiRealmConfig{
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Hasher:        hasher,
		ScopeSchema:   authz.EnterpriseScopeSchema(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	const (
		realmID   = "r_r6"
		scopeID   = "org_r6"
		readPerm  = "app:doc.read"
		writePerm = "app:doc.write"
		uri       = "spiffe://example.test/ns/gw/sa/r6"
		pw        = "SingleConn-R6-Pass!"
	)
	now := time.Now().UTC()
	if _, err := rt.Scopes.CreateNode(ctx, authz.ScopeNode{
		ID: scopeID, ParentID: authz.RootScopeID, Kind: "org", Slug: "org-r6", Name: "Org R6",
	}); err != nil {
		t.Fatal(err)
	}
	ap := domainid.DefaultAuthPolicy()
	ap.PasswordLoginEnabled = true
	if err := st.CreateRealm(ctx, domainid.Realm{
		ID: realmID, Name: "R6", Enabled: true, RootScopeID: scopeID,
		Boundary: []string{readPerm, writePerm}, AuthPolicy: ap,
		SessionPolicy: domainid.DefaultSessionPolicy(realmID, ""),
		CreatedAt:     now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, domainid.Account{
		ID: "u_r6", RealmID: realmID, Kind: domainid.AccountKindHuman,
		Email: "u@r6.test", DisplayName: "R6", AdminState: domainid.AccountAdminEnabled,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	pwHash, err := hasher.Hash(pw)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCredential(ctx, domainid.Credential{
		ID: "cred_r6", RealmID: realmID, AccountID: "u_r6",
		Type: domainid.CredentialTypePassword, SecretHash: pwHash, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WithPolicyTx(ctx, func(tx store.Store) error {
		if err := tx.UpsertRole(ctx, authz.PolicyRole{
			ID: "role_r6", RealmID: realmID, ScopeID: scopeID, Name: "Reader",
			Rules: map[string]string{readPerm: authz.EffectAllow}, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		return tx.CreateBinding(ctx, authz.PolicyBinding{
			ID: "bind_r6", ScopeID: scopeID, RealmID: realmID,
			SubjectType: authz.SubjectTypeAccount, SubjectID: "u_r6",
			RoleID: "role_r6", Inheritable: true, CreatedAt: now,
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateClient(ctx, domainid.Client{
		ID: "cli_r6", RealmID: realmID, Name: "GW", Kind: domainid.ClientKindService,
		Enabled: true, WorkloadSPIFFEURI: uri, AllowedPermissions: []string{readPerm, writePerm},
		Revision: 1, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	loginRes, err := rt.IAM.Login(ctx, domainid.LoginInput{
		RealmID: realmID, Identifier: "u@r6.test", Password: pw, IP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}

	checks := []decision.CheckInput{
		{ScopeID: scopeID, Permission: readPerm},
		{ScopeID: scopeID, Permission: writePerm},
	}

	const totalGoroutines = 64
	const writerGoroutines = 8
	errs := make(chan error, totalGoroutines*10)
	var wg sync.WaitGroup
	wg.Add(totalGoroutines)

	for i := range totalGoroutines {
		if i < writerGoroutines {
			go func(id int) {
				defer wg.Done()
				for j := range 5 {
					if _, err := st.WithPolicyTx(ctx, func(tx store.Store) error {
						return tx.UpsertRole(ctx, authz.PolicyRole{
							ID: fmt.Sprintf("role_churn_%d_%d", id, j), RealmID: realmID, ScopeID: scopeID,
							Name: "Churn", Rules: map[string]string{readPerm: authz.EffectAllow},
							CreatedAt: now, UpdatedAt: now,
						})
					}); err != nil {
						errs <- fmt.Errorf("writer %d/%d: %w", id, j, err)
						return
					}
				}
			}(i)
			continue
		}
		go func(id int) {
			defer wg.Done()
			for j := range 10 {
				out, err := rt.PDP.BatchCheck(ctx, uri, loginRes.Token, checks)
				if err != nil {
					errs <- fmt.Errorf("reader %d/%d: %w", id, j, err)
					return
				}
				if len(out) != 2 || out[0].Decision != decision.Allow || out[1].Decision != decision.Deny || out[0].EvaluatedRevision != out[1].EvaluatedRevision {
					errs <- fmt.Errorf("reader %d/%d bad verdict: %+v", id, j, out)
					return
				}
			}
		}(i)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatalf("R6 deadlock or timeout on single-connection SQLite: %v", ctx.Err())
	}
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
