package gormstore

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"time"

	"github.com/fastabc/fastiam/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Savepoints inherit the outer writer's state. A rolled-back write may
// cause a redundant rebuild, but must never re-enable a stale snapshot.
type policyFence struct {
	base   int64
	dirty  atomic.Bool
	bumped atomic.Bool
}

// PolicySnapshotBaseVersion returns the base policy revision seen by an active fence
// before any mutation occurred, or 0 once the transaction has mutated policy state.
func (s *Store) PolicySnapshotBaseVersion() int64 {
	if s.fence != nil && !s.fence.dirty.Load() {
		return s.fence.base
	}
	return 0
}

func (s *Store) markPolicyDirty() {
	if s.fence != nil {
		s.fence.dirty.Store(true)
	}
}

func (s *Store) cloneTx(db *gorm.DB, writeTx bool, fence *policyFence) *Store {
	return &Store{
		db:          db,
		dialect:     s.dialect,
		adapter:     s.adapter,
		schema:      s.schema,
		prefix:      s.prefix,
		transaction: true,
		writeTx:     writeTx,
		fence:       fence,
	}
}

// sqliteImmediateTx wraps a pinned *sql.Conn running BEGIN IMMEDIATE so multi-connection
// SQLite WAL pools wait cleanly on busy_timeout instead of failing with SQLITE_BUSY_SNAPSHOT.
// Holding conn as a named field (not embedded) hides (*sql.Conn).BeginTx from GORM while
// exposing gorm.ConnPool + gorm.TxCommitter so GORM treats it as an active transaction.
type sqliteImmediateTx struct {
	conn *sql.Conn
	ctx  context.Context
}

func (t *sqliteImmediateTx) PrepareContext(ctx context.Context, query string) (*sql.Stmt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.conn.PrepareContext(ctx, query)
}

func (t *sqliteImmediateTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.conn.ExecContext(ctx, query, args...)
}

func (t *sqliteImmediateTx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.conn.QueryContext(ctx, query, args...)
}

func (t *sqliteImmediateTx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return t.conn.QueryRowContext(ctx, query, args...)
}

func (t *sqliteImmediateTx) Commit() error {
	_, err := t.conn.ExecContext(t.ctx, "COMMIT")
	return err
}

func (t *sqliteImmediateTx) Rollback() error {
	return rollbackSQLite(t.ctx, t.conn)
}

func (s *Store) withSQLiteImmediateTx(ctx context.Context, fn func(store.Store) error) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return s.mapErr(err)
	}
	txPool := &sqliteImmediateTx{conn: conn, ctx: ctx}
	committed := false
	defer func() {
		if !committed {
			if cleanupErr := txPool.Rollback(); cleanupErr != nil {
				err = errors.Join(err, cleanupErr)
			}
		}
	}()
	txDB := s.db.Session(&gorm.Session{NewDB: true, Initialized: true, Context: ctx})
	txDB.ConnPool = txPool
	txDB.Statement.ConnPool = txPool
	if err := fn(s.cloneTx(txDB, true, s.fence)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := txPool.Commit(); err != nil {
		return s.mapErr(err)
	}
	committed = true
	return nil
}

func (s *Store) WithTx(ctx context.Context, fn func(store.Store) error) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.transaction && s.dialect == SQLite {
		return s.withSQLiteImmediateTx(ctx, fn)
	}
	// GORM executes both SAVEPOINT and ROLLBACK TO on the receiver. A
	// canceled child context must not prevent the still-live parent from
	// undoing the child before it continues and commits.
	control := ctx
	if s.transaction {
		control = s.db.Statement.Context
	}
	return s.db.WithContext(control).Transaction(func(db *gorm.DB) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.transaction {
			db = db.WithContext(ctx)
		}
		if err := fn(s.cloneTx(db, true, s.fence)); err != nil {
			return err
		}
		return ctx.Err()
	})
}

func (s *Store) withRowUpdateLock(db *gorm.DB) *gorm.DB {
	if s.adapter != nil {
		return s.adapter.ApplyRowLock(db, RowLockUpdate)
	}
	return BaseAdapter{}.ApplyRowLock(db, RowLockUpdate)
}

func (s *Store) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Reuse the transaction's snapshot, not its ability to write.
	if s.transaction {
		view := s
		if s.writeTx {
			view = s.snapshotView(ctx, s.db)
		}
		if err := fn(view); err != nil {
			return err
		}
		return ctx.Err()
	}
	if s.dialect == TiDB {
		return s.tidbSnapshot(ctx, fn)
	}
	var txOpts []*sql.TxOptions
	if s.adapter != nil {
		if opts := s.adapter.SnapshotTxOptions(); opts != nil {
			txOpts = []*sql.TxOptions{opts}
		}
	} else {
		txOpts = []*sql.TxOptions{BaseAdapter{}.SnapshotTxOptions()}
	}
	return s.db.WithContext(ctx).Transaction(func(db *gorm.DB) error {
		if err := fn(s.snapshotView(ctx, db)); err != nil {
			return err
		}
		return ctx.Err()
	}, txOpts...)
}

func (s *Store) PolicyVersion(ctx context.Context) (int64, error) {
	var model sysKVModel
	if err := s.db.WithContext(ctx).Select("int_val").Where(&sysKVModel{Key: sysKeyPolicyVersion}).Take(&model).Error; err != nil {
		return 0, s.mapErr(err)
	}
	return model.IntVal, nil
}

func (s *Store) BumpPolicyVersion(ctx context.Context) (int64, error) {
	return s.WithPolicyTx(ctx, func(store.Store) error { return nil })
}

// WithPolicyTx acquires the single writer fence by incrementing meta:policy_version first
// and runs fn inside the same transaction.
func (s *Store) WithPolicyTx(ctx context.Context, fn func(store.Store) error) (int64, error) {
	if s.transaction && !s.writeTx {
		return 0, errSnapshotWrite
	}
	var rev int64
	body := func(st store.Store) error {
		tx := st.(*Store)
		var observed int64
		if tx.dialect == TiDB && !s.transaction {
			var err error
			observed, err = tx.PolicyVersion(ctx)
			if err != nil {
				return err
			}
		}
		var err error
		rev, err = tx.advancePolicyVersion(ctx)
		if err != nil {
			return err
		}
		if tx.dialect == TiDB && !s.transaction && observed != rev-1 {
			return errors.New("gormstore: stale policy tx snapshot")
		}
		if !s.transaction {
			tx.fence = &policyFence{base: rev - 1}
			tx.fence.bumped.Store(true)
		} else {
			tx.markPolicyDirty()
			if tx.fence != nil {
				tx.fence.bumped.Store(true)
			}
		}
		if err := fn(st); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Nested policy transactions may also advance the revision.
		rev, err = tx.PolicyVersion(ctx)
		return err
	}
	var err error
	if s.dialect == SQLite && !s.transaction {
		err = s.withSQLiteImmediateTx(ctx, body)
	} else {
		err = s.WithTx(ctx, body)
	}
	if err != nil {
		return 0, err
	}
	return rev, nil
}

func (s *Store) advancePolicyVersion(ctx context.Context) (int64, error) {
	result := s.db.WithContext(ctx).Model(&sysKVModel{}).
		Where(&sysKVModel{Key: sysKeyPolicyVersion}).
		Updates(map[string]any{
			"int_val":    gorm.Expr("? + 1", clause.Column{Name: "int_val"}),
			"updated_at": time.Now().UTC(),
		})
	if result.Error != nil {
		return 0, result.Error
	}
	if result.RowsAffected != 1 {
		return 0, errors.New("gormstore: missing policy revision")
	}
	return s.PolicyVersion(ctx)
}

// WithPolicyFence protects read-authorize-write commands that do not normally change policy.
func (s *Store) WithPolicyFence(ctx context.Context, fn func(store.Store) error) (int64, error) {
	if s.transaction && !s.writeTx {
		return 0, errSnapshotWrite
	}
	if s.transaction {
		return s.WithPolicyTx(ctx, fn)
	}
	var rev int64
	body := func(st store.Store) error {
		tx := st.(*Store)
		var row sysKVModel
		q := tx.db.WithContext(ctx).Model(&sysKVModel{}).Where(&sysKVModel{Key: sysKeyPolicyVersion})
		if tx.dialect != SQLite {
			q = tx.withRowUpdateLock(q)
		}
		if err := q.Select("int_val").Take(&row).Error; err != nil {
			return err
		}
		if tx.dialect == TiDB {
			observed, err := tx.PolicyVersion(ctx)
			if err != nil {
				return err
			}
			if observed != row.IntVal {
				return errors.New("gormstore: stale policy fence snapshot")
			}
		}
		tx.fence = &policyFence{base: row.IntVal}
		if err := fn(st); err != nil {
			return err
		}
		if !tx.fence.dirty.Load() {
			return nil
		}
		var err error
		if tx.fence.bumped.Load() {
			// A savepoint may have rolled back its revision increment. Only a
			// bump still visible in this transaction covers the outer writes.
			rev, err = tx.PolicyVersion(ctx)
			if err != nil || rev != tx.fence.base {
				return err
			}
		}
		rev, err = tx.advancePolicyVersion(ctx)
		return err
	}
	var err error
	if s.dialect == SQLite {
		// BEGIN IMMEDIATE acquires SQLite's RESERVED write lock up front, avoiding SQLITE_BUSY_SNAPSHOT.
		err = s.withSQLiteImmediateTx(ctx, body)
	} else {
		err = s.WithTx(ctx, body)
	}
	if err != nil {
		return 0, err
	}
	return rev, nil
}
