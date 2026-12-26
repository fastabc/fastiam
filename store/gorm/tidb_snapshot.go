package gormstore

import (
	"context"
	"database/sql"
	"strings"

	"github.com/fastabc/fastiam/store"
	"gorm.io/gorm"
)

// TiDB implements REPEATABLE READ as snapshot isolation, but its default
// configuration rejects START TRANSACTION READ ONLY (error 1235). Keep
// isolation, narrow this Store's SQL port to GORM SELECTs, and always roll back.
func (s *Store) tidbSnapshot(ctx context.Context, fn func(store.Store) error) (err error) {
	tx := s.db.WithContext(ctx).Begin(&sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if tx.Error != nil {
		return tx.Error
	}
	defer func() {
		if rb := tx.Rollback().Error; err == nil && rb != nil {
			err = rb
		}
	}()
	if err := fn(s.snapshotView(ctx, tx)); err != nil {
		return err
	}
	return ctx.Err()
}

// snapshotView keeps the transaction's read visibility but narrows its SQL port.
// Some drivers ignore ReadOnly; nested views may share a writable outer transaction.
func (s *Store) snapshotView(ctx context.Context, tx *gorm.DB) *Store {
	db := tx.Session(&gorm.Session{NewDB: true, Initialized: true, Context: ctx})
	pool := selectOnlyPool{tx.Statement.ConnPool}
	db.ConnPool = pool
	db.Statement.ConnPool = pool
	return s.cloneTx(db, false, nil)
}

type selectOnlyPool struct{ source gorm.ConnPool }

var errSnapshotWrite = store.ErrReadOnlySnapshot

func (selectOnlyPool) PrepareContext(context.Context, string) (*sql.Stmt, error) {
	return nil, errSnapshotWrite
}
func (selectOnlyPool) ExecContext(context.Context, string, ...any) (sql.Result, error) {
	return nil, errSnapshotWrite
}

func snapshotQuery(q string) bool {
	q = strings.TrimSpace(q)
	if len(q) <= 6 || !strings.EqualFold(q[:7], "SELECT ") || strings.Contains(q, ";") {
		return false
	}
	upper := strings.ToUpper(q)
	for _, forbidden := range []string{" FOR UPDATE", " FOR SHARE", " LOCK IN SHARE MODE", " FOR NO KEY UPDATE", " FOR KEY SHARE"} {
		if strings.Contains(upper, forbidden) {
			return false
		}
	}
	return true
}

func (p selectOnlyPool) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	if !snapshotQuery(q) {
		return nil, errSnapshotWrite
	}
	return p.source.QueryContext(ctx, q, args...)
}

func (p selectOnlyPool) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	if !snapshotQuery(q) {
		c, cancel := context.WithCancel(ctx)
		cancel()
		return p.source.QueryRowContext(c, "SELECT 1")
	}
	return p.source.QueryRowContext(ctx, q, args...)
}
