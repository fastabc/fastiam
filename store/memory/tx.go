package memory

import (
	"context"

	"github.com/fastabc/fastiam/store"
)

func (s *Store) WithTx(ctx context.Context, fn func(store.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.readOnly {
		return store.ErrReadOnlySnapshot
	}
	if s.tx != nil {
		// Savepoint semantics via O(1) copy-on-write clone.
		draft := s.tx.CloneShallow()
		child := &Store{root: s.root, tx: draft, fenceDirty: s.fenceDirty, fenceBase: s.fenceBase, hasFence: s.hasFence}
		if err := fn(child); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		*s.tx = *draft
		return nil
	}
	if err := s.root.writer.Acquire(ctx); err != nil {
		return err
	}
	defer s.root.writer.Release()

	draft := s.root.cur.Load().CloneShallow()
	txStore := &Store{root: s.root, tx: draft}
	if err := fn(txStore); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	draft.Freeze()
	s.root.cur.Store(draft)
	return nil
}

func (s *Store) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Reuse the active transaction or obtain an O(1) immutable root snapshot.
	if err := fn(&Store{root: s.root, tx: s.readState(), readOnly: true}); err != nil {
		return err
	}
	return ctx.Err()
}

func (s *Store) WithPolicyTx(ctx context.Context, fn func(store.Store) error) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if s.readOnly {
		return 0, store.ErrReadOnlySnapshot
	}
	if s.tx != nil {
		err := s.WithTx(ctx, func(tx store.Store) error {
			child := tx.(*Store)
			child.tx.PolicyVersion++
			child.markDirty()
			return fn(child)
		})
		if err != nil {
			return 0, err
		}
		return s.tx.PolicyVersion, nil
	}
	if err := s.root.writer.Acquire(ctx); err != nil {
		return 0, err
	}
	defer s.root.writer.Release()

	draft := s.root.cur.Load().CloneShallow()
	base := draft.PolicyVersion
	draft.PolicyVersion++
	dirty := false
	txStore := &Store{root: s.root, tx: draft, fenceDirty: &dirty, fenceBase: base, hasFence: true}
	if err := fn(txStore); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	draft.Freeze()
	s.root.cur.Store(draft)
	return draft.PolicyVersion, nil
}

func (s *Store) WithPolicyFence(ctx context.Context, fn func(store.Store) error) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if s.readOnly {
		return 0, store.ErrReadOnlySnapshot
	}
	if s.tx != nil {
		return s.WithPolicyTx(ctx, fn)
	}
	if err := s.root.writer.Acquire(ctx); err != nil {
		return 0, err
	}
	defer s.root.writer.Release()

	draft := s.root.cur.Load().CloneShallow()
	base := draft.PolicyVersion
	dirty := false
	txStore := &Store{root: s.root, tx: draft, fenceDirty: &dirty, fenceBase: base, hasFence: true}
	if err := fn(txStore); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	var rev int64
	if dirty {
		if draft.PolicyVersion == base {
			draft.PolicyVersion++
		}
		rev = draft.PolicyVersion
	}
	draft.Freeze()
	s.root.cur.Store(draft)
	return rev, nil
}

func (s *Store) PolicyVersion(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return s.readState().PolicyVersion, nil
}

func (s *Store) BumpPolicyVersion(ctx context.Context) (int64, error) {
	return s.WithPolicyTx(ctx, func(store.Store) error { return nil })
}
