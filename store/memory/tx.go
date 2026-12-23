package memory

import (
	"context"

	"github.com/fastabc/fastiam/store"
)

func (s *Store) WithTx(ctx context.Context, fn func(store.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.tx != nil {
		// Savepoint semantics via copy-on-write clone.
		draft := s.tx.clone()
		child := &Store{root: s.root, tx: draft, readOnly: s.readOnly, fenceDirty: s.fenceDirty, fenceBase: s.fenceBase, hasFence: s.hasFence}
		if err := fn(child); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		*s.tx = *draft
		return nil
	}
	s.root.writeMu.Lock()
	defer s.root.writeMu.Unlock()

	s.root.mu.Lock()
	draft := s.root.cur.clone()
	s.root.mu.Unlock()

	txStore := &Store{root: s.root, tx: draft}
	if err := fn(txStore); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.root.mu.Lock()
	s.root.cur = draft
	s.root.mu.Unlock()
	return nil
}

func (s *Store) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.tx != nil {
		return fn(s)
	}
	s.root.mu.Lock()
	snap := s.root.cur.clone()
	s.root.mu.Unlock()
	return fn(&Store{root: s.root, tx: snap, readOnly: true})
}

func (s *Store) WithPolicyTx(ctx context.Context, fn func(store.Store) error) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if s.tx != nil {
		err := s.WithTx(ctx, func(tx store.Store) error {
			child := tx.(*Store)
			child.tx.policyVersion++
			child.markDirty()
			return fn(child)
		})
		if err != nil {
			return 0, err
		}
		return s.tx.policyVersion, nil
	}
	s.root.writeMu.Lock()
	defer s.root.writeMu.Unlock()

	s.root.mu.Lock()
	draft := s.root.cur.clone()
	s.root.mu.Unlock()

	base := draft.policyVersion
	draft.policyVersion++
	rev := draft.policyVersion
	dirty := false
	txStore := &Store{root: s.root, tx: draft, fenceDirty: &dirty, fenceBase: base, hasFence: true}
	if err := fn(txStore); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.root.mu.Lock()
	s.root.cur = draft
	s.root.mu.Unlock()
	return rev, nil
}

func (s *Store) WithPolicyFence(ctx context.Context, fn func(store.Store) error) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if s.tx != nil {
		return s.WithPolicyTx(ctx, fn)
	}
	s.root.writeMu.Lock()
	defer s.root.writeMu.Unlock()

	s.root.mu.Lock()
	draft := s.root.cur.clone()
	s.root.mu.Unlock()

	base := draft.policyVersion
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
		draft.policyVersion++
		rev = draft.policyVersion
	}
	s.root.mu.Lock()
	s.root.cur = draft
	s.root.mu.Unlock()
	return rev, nil
}

func (s *Store) PolicyVersion(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	st, unlock := s.readLock()
	defer unlock()
	return st.policyVersion, nil
}

func (s *Store) BumpPolicyVersion(ctx context.Context) (int64, error) {
	return s.WithPolicyTx(ctx, func(store.Store) error { return nil })
}
