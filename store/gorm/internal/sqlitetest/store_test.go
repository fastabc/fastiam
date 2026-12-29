package sqlitetest_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/pdp"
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

func TestGORMStorePrefixNormalizationAndSchemaReject(t *testing.T) {
	ctx := context.Background()

	// 1. Auto trailing '_' normalization ("app" -> "app_") and no legacy migration ledger.
	opts := store.TableOptions{Prefix: "app"}
	st := openTestSQLite(t, opts, 1)
	if st.Prefix() != "app_" {
		t.Fatalf("Prefix() = %q, want app_", st.Prefix())
	}
	if err := st.AutoMigrate(ctx); err != nil {
		t.Fatalf("second AutoMigrate failed: %v", err)
	}
	want, err := gormstore.TableNames(opts)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := st.DB().Raw(`SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'app_%' ORDER BY name ASC`).Scan(&got).Error; err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	if len(got) != 18 || !reflect.DeepEqual(got, want) {
		t.Fatalf("app_* tables mismatch:\n got (%d): %v\nwant (%d): %v", len(got), got, len(want), want)
	}
	var migTableCount int
	if err := st.DB().Raw(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_app_migrations'`).Scan(&migTableCount).Error; err != nil || migTableCount != 0 {
		t.Fatalf("unexpected legacy _app_migrations table: count=%d err=%v", migTableCount, err)
	}

	// 2. Non-empty SQL Schema must fail closed on SQLite with domain.ErrInvalid.
	dsn := filepath.Join(t.TempDir(), "schema_reject.sqlite")
	if _, err := gormstore.Open(sqlite.Open(dsn), gormstore.Options{
		Dialect:     gormstore.SQLite,
		Table:       store.TableOptions{Schema: "iam", NoPrefix: true},
		AutoMigrate: true,
		Owned:       true,
	}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("SQLite with Schema='iam' err = %v, want domain.ErrInvalid", err)
	}

	// 3. New(*gorm.DB, ...) shares ConnPool with isolated prefixNamer & PrepareStmt.
	altOpts := store.TableOptions{Prefix: "alt"}
	alt, err := gormstore.New(st.DB(), gormstore.Options{
		Dialect:     gormstore.SQLite,
		Table:       altOpts,
		AutoMigrate: true,
		PrepareStmt: true,
	})
	if err != nil {
		t.Fatalf("gormstore.New alt prefix: %v", err)
	}
	t.Cleanup(func() {
		if err := alt.Close(); err != nil {
			t.Error(err)
		}
	})
	altWant, _ := gormstore.TableNames(altOpts)
	var altGot []string
	if err := alt.DB().Raw(`SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'alt_%' ORDER BY name ASC`).Scan(&altGot).Error; err != nil {
		t.Fatal(err)
	}
	if len(altGot) != 18 || !reflect.DeepEqual(altGot, altWant) {
		t.Fatalf("alt_* tables mismatch:\n got (%d): %v\nwant (%d): %v", len(altGot), altGot, len(altWant), altWant)
	}

	// 4. Full 12-port conformance suite on auto-normalized "app" -> "app_" prefix.
	storetest.Run(t, func(t *testing.T) store.Store {
		return openTestSQLite(t, opts, 1)
	})
}

func TestGORMStoreMultiConnSQLiteBeginImmediateNoBusySnapshot(t *testing.T) {
	ctx := t.Context()
	// Open WAL SQLite with multiple connections and hammer concurrent WithPolicyFence + WithPolicyTx.
	st := openTestSQLite(t, store.TableOptions{}, 4)
	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for i := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 5 {
				if (id+j)%2 == 0 {
					_, err := st.WithPolicyFence(ctx, func(tx store.Store) error {
						return tx.UpsertRole(ctx, authz.PolicyRole{
							ID: fmt.Sprintf("r_f_%d_%d", id, j), ScopeID: authz.RootScopeID, Name: "Fence",
						})
					})
					if err != nil {
						errCh <- err
						return
					}
				} else {
					_, err := st.WithPolicyTx(ctx, func(tx store.Store) error {
						return tx.UpsertRole(ctx, authz.PolicyRole{
							ID: fmt.Sprintf("r_t_%d_%d", id, j), ScopeID: authz.RootScopeID, Name: "Tx",
						})
					})
					if err != nil {
						errCh <- err
						return
					}
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent SQLite BEGIN IMMEDIATE failed: %v", err)
	}
}

func TestGORMStore_R6_SQLiteSingleConnPDPNoDeadlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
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
			Rules: map[string]authz.Effect{readPerm: authz.EffectAllow}, CreatedAt: now, UpdatedAt: now,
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
	loginRes, err := rt.Identity.Login(ctx, domainid.LoginInput{
		RealmID: realmID, Identifier: "u@r6.test", Password: pw, IP: "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}

	checks := []decision.CheckInput{
		{ScopeID: scopeID, Permission: readPerm},
		{ScopeID: scopeID, Permission: writePerm},
	}

	valid := func(out []decision.CheckOutput) bool {
		return len(out) == 2 && out[0].Decision == decision.Allow && out[1].Decision == decision.Deny &&
			out[0].EvaluatedRevision == out[1].EvaluatedRevision
	}
	sqlDB, err := st.DB().DB()
	if err != nil {
		t.Fatal(err)
	}
	if !t.Run("QueuedDeadlineAndRecovery", func(t *testing.T) {
		// Occupy the only connection. The production service must fail closed
		// on a queued request whose caller deadline expires, then recover.
		conn, err := sqlDB.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		requestCtx, stop := context.WithTimeout(ctx, 50*time.Millisecond)
		out, err := rt.PDP.BatchCheck(requestCtx, uri, loginRes.Token, checks)
		stop()
		if !errors.Is(err, context.DeadlineExceeded) || len(out) != 0 {
			t.Fatalf("queued request: want deadline with no decisions, got %d decisions err=%v", len(out), err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		out, err = rt.PDP.BatchCheck(ctx, uri, loginRes.Token, checks)
		if err != nil || !valid(out) {
			t.Fatalf("PDP did not recover after queued cancellation: %v", err)
		}
	}) {
		return
	}

	// This is a contention/deadlock regression, not a production latency
	// SLO benchmark. A race-instrumented CI machine can queue 56 readers
	// behind the only connection for longer than the normal 2s PDP budget.
	// Keep the actual production service deadline unchanged.
	stress, err := pdp.NewStoreService(st, rt.Policy, rt.Identity, pdp.WithTimeout(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	const totalGoroutines = 64
	const writerGoroutines = 8
	errs := make(chan error, totalGoroutines*10)
	var reads, writes atomic.Uint64
	start := make(chan struct{})
	initialWaits := sqlDB.Stats().WaitCount
	var wg sync.WaitGroup
	wg.Add(totalGoroutines)

	for i := range totalGoroutines {
		if i < writerGoroutines {
			go func(id int) {
				defer wg.Done()
				<-start
				for j := range 5 {
					if _, err := st.WithPolicyTx(ctx, func(tx store.Store) error {
						return tx.UpsertRole(ctx, authz.PolicyRole{
							ID: fmt.Sprintf("role_churn_%d_%d", id, j), RealmID: realmID, ScopeID: scopeID,
							Name: "Churn", Rules: map[string]authz.Effect{readPerm: authz.EffectAllow},
							CreatedAt: now, UpdatedAt: now,
						})
					}); err != nil {
						errs <- fmt.Errorf("writer %d/%d: %w", id, j, err)
						return
					}
					writes.Add(1)
				}
			}(i)
			continue
		}
		go func(id int) {
			defer wg.Done()
			<-start
			for j := range 10 {
				out, err := stress.BatchCheck(ctx, uri, loginRes.Token, checks)
				if err != nil {
					errs <- fmt.Errorf("reader %d/%d: %w", id, j, err)
					return
				}
				if !valid(out) {
					errs <- fmt.Errorf("reader %d/%d bad verdict: %+v", id, j, out)
					return
				}
				reads.Add(1)
			}
		}(i)
	}

	close(start)
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	stopWorkers := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	lastProgress := time.Now()
	var previous uint64
waitForWorkers:
	for {
		select {
		case <-done:
			break waitForWorkers
		case <-ctx.Done():
			stopWorkers()
			t.Fatalf("R6 timeout on single-connection SQLite: reads=%d writes=%d", reads.Load(), writes.Load())
		case <-tick.C:
			progress := reads.Load() + writes.Load()
			if progress != previous {
				previous, lastProgress = progress, time.Now()
			} else if time.Since(lastProgress) >= 4*time.Second {
				stopWorkers()
				t.Fatalf("R6 no SQL progress for 4s: reads=%d writes=%d", reads.Load(), writes.Load())
			}
		}
	}
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if reads.Load() != (totalGoroutines-writerGoroutines)*10 || writes.Load() != writerGoroutines*5 {
		t.Fatalf("incomplete R6 workload: reads=%d writes=%d", reads.Load(), writes.Load())
	}
	stats := sqlDB.Stats()
	if stats.InUse != 0 || stats.WaitCount <= initialWaits {
		t.Fatalf("single connection not released or contention not exercised: %+v", stats)
	}
	t.Logf("R6 completed %d reads and %d writes; queued SQL waits=%d", reads.Load(), writes.Load(), stats.WaitCount-initialWaits)
}

func TestGORMStoreVerifySchema(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts store.TableOptions
	}{
		{"DefaultPrefix", store.TableOptions{}},
		{"CustomPrefix", store.TableOptions{Prefix: "auth"}},
		{"NoPrefix", store.TableOptions{NoPrefix: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			dsn := filepath.Join(t.TempDir(), "verify.sqlite") + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
			st, err := gormstore.Open(sqlite.Open(dsn), gormstore.Options{
				Dialect: gormstore.SQLite, Table: tc.opts, Owned: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			sqlDB, err := st.DB().DB()
			if err != nil {
				t.Fatal(err)
			}
			check := func(wantOK bool) {
				t.Helper()
				for _, verify := range []func() error{
					func() error { return st.VerifySchema(ctx) },
					func() error { return gormstore.VerifySchema(ctx, sqlDB, gormstore.SQLite, tc.opts) },
				} {
					if err := verify(); (err == nil) != wantOK {
						t.Fatalf("VerifySchema = %v, want success=%t", err, wantOK)
					}
				}
			}
			reject := func() {
				t.Helper()
				check(false)
				if err := st.AutoMigrate(ctx); err == nil {
					t.Fatal("AutoMigrate accepted an incompatible namespace")
				}
			}
			check(false)
			var tables int
			if err := sqlDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'").Scan(&tables); err != nil || tables != 0 {
				t.Fatalf("VerifySchema modified empty database: tables=%d err=%v", tables, err)
			}

			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := sqlDB.ExecContext(ctx, query, args...); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"_" + st.Prefix() + "migrations", "_" + st.Prefix() + "iam_migrations"} {
				legacy := gormstore.QuoteIdent(gormstore.SQLite, name)
				exec("CREATE TABLE " + legacy + " (version INTEGER PRIMARY KEY)")
				exec("INSERT INTO " + legacy + " VALUES (1)")
				reject()
				if err := sqlDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'").Scan(&tables); err != nil || tables != 1 {
					t.Fatalf("initializer modified a legacy namespace: tables=%d err=%v", tables, err)
				}
				exec("DROP TABLE " + legacy)
			}

			realms := gormstore.QuoteIdent(gormstore.SQLite, st.Prefix()+"realms")
			exec("CREATE TABLE " + realms + " (value TEXT NOT NULL)")
			exec("INSERT INTO " + realms + " VALUES ('keep')")
			reject()
			var value string
			if err := sqlDB.QueryRowContext(ctx, "SELECT value FROM "+realms).Scan(&value); err != nil || value != "keep" {
				t.Fatalf("initializer modified incompatible data: value=%q err=%v", value, err)
			}
			exec("DROP TABLE " + realms)

			if tc.opts.NoPrefix {
				// The host-managed fresh SQL and guarded initializer share the baseline.
				statements, err := gormstore.SchemaStatements(gormstore.SQLite, tc.opts)
				if err != nil {
					t.Fatal(err)
				}
				for _, statement := range statements {
					exec(statement)
				}
			} else if err := st.AutoMigrate(ctx); err != nil {
				t.Fatal(err)
			}
			check(true)
			if rev, err := st.PolicyVersion(ctx); err != nil || rev != 1 {
				t.Fatalf("initial policy version: %d, %v", rev, err)
			}
			if root, err := st.GetScopeNode(ctx, authz.RootScopeID); err != nil || root.Path != "/"+authz.RootScopeID {
				t.Fatalf("missing initial root scope: %+v, %v", root, err)
			}
			rev, err := st.BumpPolicyVersion(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.AutoMigrate(ctx); err != nil {
				t.Fatal(err)
			}
			if got, err := st.PolicyVersion(ctx); err != nil || got != rev {
				t.Fatalf("reinitialization changed policy revision: got=%d want=%d err=%v", got, rev, err)
			}

			sys := gormstore.QuoteIdent(gormstore.SQLite, st.Prefix()+"sys_kv")
			current := gormstore.CurrentSchemaVersion
			const marker = "meta:schema_version"
			exec("UPDATE "+sys+" SET int_val = ? WHERE key = ?", current+1, marker)
			reject()
			exec("UPDATE "+sys+" SET int_val = ? WHERE key = ?", current, marker)
			check(true)
			exec("DELETE FROM "+sys+" WHERE key = ?", marker)
			reject()
			exec("INSERT INTO "+sys+" (key, int_val, value_json, updated_at) VALUES (?, ?, '{}', CURRENT_TIMESTAMP)", marker, current)
			check(true)

			// Even a valid marker cannot make a missing core table acceptable.
			exec("DROP TABLE " + gormstore.QuoteIdent(gormstore.SQLite, st.Prefix()+"audit_events"))
			reject()
		})
	}
}

func TestGORMConcurrentSchemaInitialization(t *testing.T) {
	ctx := t.Context()
	dsn := filepath.Join(t.TempDir(), "concurrent-init.sqlite") + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	var stores []*gormstore.Store
	for range 2 {
		st, err := gormstore.Open(sqlite.Open(dsn), gormstore.Options{Dialect: gormstore.SQLite, Owned: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		stores = append(stores, st)
	}
	start := make(chan struct{})
	results := make(chan error, len(stores))
	for _, st := range stores {
		go func() {
			<-start
			results <- st.AutoMigrate(ctx)
		}()
	}
	close(start)
	for range stores {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	for _, st := range stores {
		if err := st.VerifySchema(ctx); err != nil {
			t.Fatal(err)
		}
		if rev, err := st.PolicyVersion(ctx); err != nil || rev != 1 {
			t.Fatalf("policy seed after concurrent initialization: %d, %v", rev, err)
		}
	}
}
