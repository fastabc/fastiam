// Package integrationtest exercises actual disposable PostgreSQL and MySQL
// databases. No DSN means skip; CI separately requires both explicit suites.
// Each store owns a freshly created random schema/database, not an existing
// application namespace. All SQL drivers remain confined to this test module.
package integrationtest_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	gormstore "github.com/fastabc/fastiam/store/gorm"
	"github.com/fastabc/fastiam/store/storetest"
	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type backend struct {
	dialect gormstore.Dialect
	admin   *sql.DB
	mysql   *mysqldriver.Config
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestPostgresStore(t *testing.T) {
	dsn := os.Getenv("FASTIAM_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set FASTIAM_POSTGRES_DSN to a disposable database")
	}
	conf, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid disposable PostgreSQL DSN")
	}
	conf.ConnectTimeout = 5 * time.Second
	b := backend{dialect: gormstore.Postgres, admin: stdlib.OpenDB(*conf)}
	b.run(t)
}

func TestMySQLStore(t *testing.T) {
	dsn := os.Getenv("FASTIAM_MYSQL_DSN")
	if dsn == "" {
		t.Skip("set FASTIAM_MYSQL_DSN to a disposable database")
	}
	conf, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal("invalid disposable MySQL DSN")
	}
	conf.ParseTime, conf.MultiStatements, conf.Loc = true, false, time.UTC
	conf.Timeout, conf.ReadTimeout, conf.WriteTimeout = 5*time.Second, 20*time.Second, 20*time.Second
	db, err := sql.Open("mysql", conf.FormatDSN())
	if err != nil {
		t.Fatal("cannot open disposable MySQL configuration")
	}
	b := backend{dialect: gormstore.MySQL, admin: db, mysql: conf}
	b.run(t)
}

func (b backend) run(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { _ = b.admin.Close() })
	b.admin.SetMaxOpenConns(8)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := b.admin.PingContext(ctx); err != nil {
		t.Fatal("configured disposable database is unreachable")
	}
	if !t.Run("EngineIdentity", func(t *testing.T) {
		var version string
		must(t, b.admin.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version))
		switch b.dialect {
		case gormstore.Postgres:
			if !strings.HasPrefix(version, "PostgreSQL ") {
				t.Fatal("expected PostgreSQL engine")
			}
		case gormstore.MySQL:
			var comment string
			must(t, b.admin.QueryRowContext(ctx, "SELECT @@version_comment").Scan(&comment))
			if !strings.Contains(strings.ToLower(comment), "mysql") ||
				strings.Contains(strings.ToLower(version), "mariadb") || strings.Contains(strings.ToLower(version), "tidb") {
				t.Fatal("expected MySQL engine, not MariaDB/TiDB")
			}
			t.Logf("engine: %s", comment)
		}
		t.Logf("server version: %s", version)
	}) {
		// The fixture is not the expected SQL engine; do not mutate it.
		return
	}
	for _, c := range []struct {
		name   string
		prefix string
	}{{"DefaultPrefix", ""}, {"CustomPrefix", "app"}} {
		t.Run(c.name, func(t *testing.T) {
			storetest.Run(t, func(t *testing.T) store.Store {
				s, _ := b.open(t, store.TableOptions{Prefix: c.prefix})
				return s
			})
		})
	}
	t.Run("MigrationsAndPrefixIsolation", b.checkMigrations)
	t.Run("ConcurrentPolicyUpdates", b.checkConcurrentPolicy)
	t.Run("ConsistentSnapshot", b.checkSnapshot)
}

// open returns a new IAM store in a randomly named namespace that this test
// creates and owns. Failed CREATE never registers a cleanup for an existing
// namespace. MySQL uses its own database, because Schema is PostgreSQL-only.
func (b backend) open(t *testing.T, opts store.TableOptions) (*gormstore.Store, string) {
	t.Helper()
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	ns := "fastiam_it_" + hex.EncodeToString(nonce[:])
	quoted := gormstore.QuoteIdent(b.dialect, ns)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	var dialector gorm.Dialector
	if b.dialect == gormstore.Postgres {
		_, err := b.admin.ExecContext(ctx, "CREATE SCHEMA "+quoted)
		must(t, err)
		t.Cleanup(func() {
			clean, stop := context.WithTimeout(context.Background(), 20*time.Second)
			defer stop()
			if _, err := b.admin.ExecContext(clean, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
				t.Errorf("cleanup newly created PostgreSQL schema: %v", err)
			}
		})
		opts.Schema = ns
		dialector = postgres.New(postgres.Config{Conn: b.admin})
	} else {
		_, err := b.admin.ExecContext(ctx, "CREATE DATABASE "+quoted)
		must(t, err)
		t.Cleanup(func() {
			clean, stop := context.WithTimeout(context.Background(), 20*time.Second)
			defer stop()
			if _, err := b.admin.ExecContext(clean, "DROP DATABASE "+quoted); err != nil {
				t.Errorf("cleanup newly created MySQL database: %v", err)
			}
		})
		cfg := b.mysql.Clone()
		cfg.DBName = ns
		db, err := sql.Open("mysql", cfg.FormatDSN())
		if err != nil {
			t.Fatal("cannot open isolated MySQL database")
		}
		db.SetMaxOpenConns(8)
		t.Cleanup(func() { _ = db.Close() })
		dialector = mysql.New(mysql.Config{Conn: db})
	}
	st, err := gormstore.Open(dialector, gormstore.Options{Dialect: b.dialect, Table: opts})
	must(t, err)
	must(t, st.AutoMigrate(ctx))
	return st, ns
}

func (b backend) checkMigrations(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	base, ns := b.open(t, store.TableOptions{})
	if base.Prefix() != store.DefaultTablePrefix {
		t.Fatal("default prefix differs from store contract")
	}
	altOpts := store.TableOptions{Prefix: "app", Schema: base.Schema()}
	alt, err := gormstore.New(base.DB(), gormstore.Options{Dialect: b.dialect, Table: altOpts})
	must(t, err)
	t.Cleanup(func() { must(t, alt.Close()) })
	basePool, err := base.DB().DB()
	must(t, err)
	altPool, err := alt.DB().DB()
	must(t, err)
	if altPool != basePool {
		t.Fatal("custom-prefix wrapper did not borrow the host SQL pool")
	}
	must(t, alt.AutoMigrate(ctx))
	if alt.Prefix() != "app_" {
		t.Fatal("custom prefix was not normalized")
	}

	realm := func(name string) domainid.Realm {
		return domainid.Realm{ID: "shared-id", Name: name, Enabled: true, RootScopeID: authz.RootScopeID}
	}
	must(t, base.CreateRealm(ctx, realm("default-space")))
	must(t, alt.CreateRealm(ctx, realm("custom-space")))
	rev, err := base.BumpPolicyVersion(ctx)
	must(t, err)
	assertState := func() {
		t.Helper()
		r, err := base.GetRealm(ctx, "shared-id")
		if err != nil || r.Name != "default-space" {
			t.Fatal("default namespace changed", err)
		}
		r, err = alt.GetRealm(ctx, "shared-id")
		if err != nil || r.Name != "custom-space" {
			t.Fatal("custom namespace changed", err)
		}
		if version, err := base.PolicyVersion(ctx); err != nil || version != rev {
			t.Fatal("migration reset default policy revision", err)
		}
		if version, err := alt.PolicyVersion(ctx); err != nil || version != 1 {
			t.Fatal("default revision affected custom namespace", err)
		}
	}
	must(t, base.AutoMigrate(ctx))
	must(t, alt.AutoMigrate(ctx))
	assertState()

	table := func(name string) string {
		q := gormstore.QuoteIdent(b.dialect, name)
		if base.Schema() != "" {
			return gormstore.QuoteIdent(b.dialect, base.Schema()) + "." + q
		}
		return q
	}
	// Adopt the actual previous migration table in this freshly created
	// fixture. Keep data and columns; only simulate a legacy v1 checkpoint.
	oldName, legacyName := "_iam_migrations", "_iam_iam_migrations"
	if b.dialect == gormstore.Postgres {
		must(t, base.DB().WithContext(ctx).Exec("ALTER TABLE "+table(oldName)+" RENAME TO "+gormstore.QuoteIdent(b.dialect, legacyName)).Error)
	} else {
		must(t, base.DB().WithContext(ctx).Exec("RENAME TABLE "+table(oldName)+" TO "+table(legacyName)).Error)
	}
	must(t, base.DB().WithContext(ctx).Exec("DELETE FROM "+table(legacyName)+" WHERE version > ?", 1).Error)
	must(t, base.AutoMigrate(ctx))
	must(t, base.AutoMigrate(ctx))
	assertState()

	for _, name := range []string{oldName, "_app_migrations"} {
		var versions []int
		must(t, base.DB().WithContext(ctx).Raw("SELECT version FROM "+table(name)+" ORDER BY version").Scan(&versions).Error)
		if !slices.Equal(versions, []int{1, 2, 3}) {
			t.Fatalf("migration checkpoint set %s = %v, expected [1 2 3]", name, versions)
		}
	}
	var want []string
	for _, st := range []*gormstore.Store{base, alt} {
		names, err := gormstore.TableNames(store.TableOptions{Prefix: st.Prefix(), Schema: st.Schema()})
		must(t, err)
		for _, name := range names {
			want = append(want, strings.TrimPrefix(name, ns+"."))
		}
	}
	want = append(want, oldName, legacyName, "_app_migrations")
	slices.Sort(want)
	var got []string
	must(t, base.DB().WithContext(ctx).Raw("SELECT table_name FROM information_schema.tables WHERE table_schema = ? AND table_type = 'BASE TABLE' ORDER BY table_name", ns).Scan(&got).Error)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("isolated physical tables mismatch: got=%v want=%v", got, want)
	}
}

func (b backend) checkConcurrentPolicy(t *testing.T) {
	st, _ := b.open(t, store.TableOptions{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	base, err := st.PolicyVersion(ctx)
	must(t, err)
	const writers, count = 8, 4
	type result struct {
		revision int64
		err      error
	}
	results := make(chan result, writers*count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := range count {
				tx := st.WithPolicyTx
				if (i+j)%2 == 0 {
					tx = st.WithPolicyFence
				}
				id := fmt.Sprintf("role_%d_%d", i, j)
				rev, err := tx(ctx, func(tx store.Store) error {
					return tx.UpsertRole(ctx, authz.PolicyRole{ID: id, ScopeID: authz.RootScopeID, Name: id})
				})
				results <- result{rev, err}
				if err != nil {
					return
				}
			}
		}()
	}
	close(start)
	go func() { wg.Wait(); close(results) }()
	var revisions []int64
	for {
		select {
		case <-ctx.Done():
			t.Fatal("concurrent policy transactions did not finish", ctx.Err())
		case r, ok := <-results:
			if !ok {
				goto complete
			}
			if r.err != nil {
				t.Error(r.err)
			} else {
				revisions = append(revisions, r.revision)
			}
		}
	}
complete:
	if len(revisions) != writers*count {
		t.Fatalf("successful transactions = %d, expected %d", len(revisions), writers*count)
	}
	slices.Sort(revisions)
	for i, revision := range revisions {
		if revision != base+int64(i+1) {
			t.Fatalf("lost or duplicate policy revision: %v", revisions)
		}
	}
	final, err := st.PolicyVersion(ctx)
	if err != nil || final != base+writers*count {
		t.Fatal("unexpected final policy revision", err)
	}
	for i := range writers {
		for j := range count {
			id := fmt.Sprintf("role_%d_%d", i, j)
			_, err := st.GetRole(ctx, id)
			must(t, err)
		}
	}
}

func (b backend) checkSnapshot(t *testing.T) {
	st, _ := b.open(t, store.TableOptions{})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	start := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		select {
		case <-start:
		case <-ctx.Done():
			done <- ctx.Err()
			return
		}
		_, err := st.WithPolicyTx(ctx, func(tx store.Store) error {
			return tx.UpsertRole(ctx, authz.PolicyRole{ID: "later", ScopeID: authz.RootScopeID, Name: "Later"})
		})
		done <- err
	}()
	var before int64
	err := st.WithSnapshot(ctx, func(snap store.Store) error {
		var err error
		before, err = snap.PolicyVersion(ctx)
		if err != nil {
			return err
		}
		close(start)
		select {
		case err := <-done:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
		after, err := snap.PolicyVersion(ctx)
		if err != nil {
			return err
		}
		if after != before {
			return fmt.Errorf("snapshot changed policy revision: %d -> %d", before, after)
		}
		if _, err := snap.GetRole(ctx, "later"); !errors.Is(err, domain.ErrNotFound) {
			return errors.New("snapshot unexpectedly saw a concurrent committed role")
		}
		return nil
	})
	must(t, err)
	after, err := st.PolicyVersion(ctx)
	if err != nil || after != before+1 {
		t.Fatal("writer revision not visible after snapshot", err)
	}
	_, err = st.GetRole(ctx, "later")
	must(t, err)
}
