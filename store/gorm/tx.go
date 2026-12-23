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
	base  int64
	dirty atomic.Bool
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
		prefix:      s.prefix,
		transaction: true,
		writeTx:     writeTx,
		fence:       fence,
	}
}

func (s *Store) WithTx(ctx context.Context, fn func(store.Store) error) error {
	return s.db.WithContext(ctx).Transaction(func(db *gorm.DB) error {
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
	// An existing transaction already holds a snapshot; avoid nested SQL savepoints.
	if s.transaction {
		return fn(s)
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
		if err := fn(s.cloneTx(db, false, nil)); err != nil {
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
	var rev int64
	err := s.WithTx(ctx, func(st store.Store) error {
		tx := st.(*Store)
		var err error
		rev, err = tx.advancePolicyVersion(ctx)
		if err != nil {
			return err
		}
		if !s.transaction {
			tx.fence = &policyFence{base: rev - 1}
		} else {
			tx.markPolicyDirty()
		}
		return fn(st)
	})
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
	if s.transaction {
		return s.WithPolicyTx(ctx, fn)
	}
	var rev int64
	err := s.WithTx(ctx, func(st store.Store) error {
		tx := st.(*Store)
		var row sysKVModel
		q := tx.db.WithContext(ctx).Model(&sysKVModel{}).Where(&sysKVModel{Key: sysKeyPolicyVersion})
		if tx.dialect == SQLite {
			// Acquire SQLite RESERVED writer lock without modifying int_val or updated_at.
			if err := q.Session(&gorm.Session{}).UpdateColumn("int_val", gorm.Expr("?", clause.Column{Name: "int_val"})).Error; err != nil {
				return err
			}
		} else {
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
		rev, err = tx.advancePolicyVersion(ctx)
		return err
	})
	if err != nil {
		return 0, err
	}
	return rev, nil
}
