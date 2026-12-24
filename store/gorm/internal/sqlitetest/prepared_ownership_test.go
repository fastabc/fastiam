package sqlitetest_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	gormstore "github.com/fastabc/fastiam/store/gorm"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func mustDB(t *testing.T, s *gormstore.Store) *sql.DB {
	t.Helper()
	db, err := s.DB().DB()
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func cachedSelect(t *testing.T, db *gorm.DB) (*gorm.PreparedStmtDB, *sql.Stmt) {
	t.Helper()
	var one int
	if err := db.WithContext(t.Context()).Raw("SELECT 1").Scan(&one).Error; err != nil || one != 1 {
		t.Fatal("cache fixture query failed", err)
	}
	cache, ok := db.ConnPool.(*gorm.PreparedStmtDB)
	if !ok {
		t.Fatal("expected prepared statement cache")
	}
	stmt, ok := cache.Stmts.Get("SELECT 1")
	if !ok || stmt.Stmt == nil {
		t.Fatal("expected cached SELECT 1")
	}
	return cache, stmt.Stmt
}

func assertStmtOpen(t *testing.T, stmt *sql.Stmt) {
	t.Helper()
	var one int
	if err := stmt.QueryRowContext(t.Context()).Scan(&one); err != nil || one != 1 {
		t.Fatal("borrowed statement unexpectedly closed", err)
	}
}

func assertStmtClosed(t *testing.T, stmt *sql.Stmt) {
	t.Helper()
	var one int
	if err := stmt.QueryRowContext(t.Context()).Scan(&one); err == nil {
		t.Fatal("owned statement remained usable after Close")
	}
}

func TestGORMPreparedCacheOwnershipAndSharedPool(t *testing.T) {
	ctx := t.Context()
	dsn := filepath.Join(t.TempDir(), "prepared.sqlite")
	host, err := gormstore.Open(sqlite.Open(dsn), gormstore.Options{
		Dialect: gormstore.SQLite, Owned: true, PrepareStmt: true, AutoMigrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	hostDB := mustDB(t, host)
	hostCache, hostStmt := cachedSelect(t, host.DB())
	for _, prepare := range []bool{false, true} {
		prefix := "borrowed"
		if prepare {
			prefix = "independent"
		}
		t.Run(prefix, func(t *testing.T) {
			wrapped, err := gormstore.New(host.DB(), gormstore.Options{
				Dialect: gormstore.SQLite, Table: store.TableOptions{Prefix: prefix},
				PrepareStmt: prepare, AutoMigrate: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = wrapped.Close() })
			if got := mustDB(t, wrapped); got != hostDB {
				// On regression, release the unexpectedly opened test pool.
				if cache, ok := wrapped.DB().ConnPool.(*gorm.PreparedStmtDB); ok {
					cache.Close()
				}
				_ = got.Close()
				t.Fatal("New opened a second SQL pool instead of borrowing the host")
			}
			cache, stmt := cachedSelect(t, wrapped.DB())
			if prepare {
				if cache == hostCache || cache.ConnPool != hostCache || stmt == hostStmt {
					t.Fatal("wrapper-owned prepared cache is not independent")
				}
			} else if cache != hostCache || stmt != hostStmt {
				t.Fatal("wrapper did not borrow host's prepared cache")
			}
			realm := domainid.Realm{ID: prefix, Name: prefix, Enabled: true, RootScopeID: authz.RootScopeID}
			if err := wrapped.WithTx(ctx, func(tx store.Store) error {
				if err := tx.CreateRealm(ctx, realm); err != nil {
					return err
				}
				realm.Name += "-updated"
				return tx.UpdateRealm(ctx, realm)
			}); err != nil {
				t.Fatal(err)
			}
			if got, err := wrapped.GetRealm(ctx, realm.ID); err != nil || got.Name != realm.Name {
				t.Fatal("wrapper transaction lost its namespace or update", err)
			}
			if _, err := host.GetRealm(ctx, realm.ID); !errors.Is(err, domain.ErrNotFound) {
				t.Fatal("wrapper schema cache used the host's table prefix", err)
			}
			if err := wrapped.DeleteRealm(ctx, realm.ID); err != nil {
				t.Fatal(err)
			}
			if err := wrapped.Close(); err != nil {
				t.Fatal(err)
			}
			if prepare {
				if len(cache.Stmts.Keys()) != 0 {
					t.Fatal("owned cache was not emptied")
				}
				assertStmtClosed(t, stmt)
			}
			assertStmtOpen(t, hostStmt)
			if err := hostDB.PingContext(ctx); err != nil {
				t.Fatal("wrapped Close closed the host SQL pool", err)
			}
		})
	}
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
	assertStmtClosed(t, hostStmt)
	if err := hostDB.PingContext(ctx); err == nil {
		t.Fatal("owned SQL pool was not closed")
	}
}

var errFixtureMigration = errors.New("fixture migration failure")

type failAfterPrepare struct {
	gormstore.SQLiteAdapter
	stmt  *sql.Stmt
	cache *gorm.PreparedStmtDB
}

func (a *failAfterPrepare) AfterAutoMigrate(ctx context.Context, db *gorm.DB) error {
	var one int
	if err := db.WithContext(ctx).Raw("SELECT 1").Scan(&one).Error; err != nil {
		return err
	}
	a.cache = db.ConnPool.(*gorm.PreparedStmtDB)
	stmt, ok := a.cache.Stmts.Get("SELECT 1")
	if !ok {
		return errors.New("fixture statement missing")
	}
	a.stmt = stmt.Stmt
	return errFixtureMigration
}

func TestGORMPreparedCacheReleasedOnMigrationError(t *testing.T) {
	host := openTestSQLite(t, store.TableOptions{}, 1)
	hostDB := mustDB(t, host)
	for _, wrap := range []bool{true, false} {
		prefix := "open_error"
		if wrap {
			prefix = "wrap_error"
		}
		t.Run(prefix, func(t *testing.T) {
			a := &failAfterPrepare{}
			opts := gormstore.Options{
				Dialect: gormstore.SQLite, Table: store.TableOptions{Prefix: prefix}, Adapter: a,
				PrepareStmt: true, AutoMigrate: true,
			}
			var st *gormstore.Store
			var err error
			if wrap {
				st, err = gormstore.New(host.DB(), opts)
			} else {
				st, err = gormstore.Open(&sqlite.Dialector{Conn: hostDB}, opts)
			}
			if st != nil || !errors.Is(err, errFixtureMigration) || a.stmt == nil {
				t.Fatal("failed migration did not reach prepared-statement fixture", err)
			}
			if len(a.cache.Stmts.Keys()) != 0 {
				t.Fatal("failed migration retained wrapper-owned prepared cache")
			}
			assertStmtClosed(t, a.stmt)
			if err := hostDB.PingContext(t.Context()); err != nil {
				t.Fatal("failed migration closed borrowed host SQL pool", err)
			}
		})
	}
}
