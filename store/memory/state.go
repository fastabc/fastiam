// Package memory provides a concurrency-safe, transactional in-memory implementation
// of store.Store with copy-on-write rollback and O(1) lock-free repeatable-read snapshots.
package memory

import (
	"context"
	"sync/atomic"

	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/internal/memstate"
	"github.com/fastabc/fastkit/syncx"
)

// Store implements store.Store in memory with full transactional rollback and snapshot isolation.
type Store struct {
	root       *rootState
	tx         *memstate.State
	readOnly   bool
	fenceDirty *bool
	fenceBase  int64
	hasFence   bool
}

type rootState struct {
	writer syncx.Gate
	cur    atomic.Pointer[memstate.State]
}

var _ store.Store = (*Store)(nil)

// New creates an empty transactional in-memory store seeded with root scope and PolicyVersion=1.
func New() *Store {
	rs := &rootState{writer: syncx.NewGate()}
	init := memstate.New()
	init.Freeze()
	rs.cur.Store(init)
	return &Store{root: rs}
}

func (s *Store) Close() error { return nil }

func (s *Store) PolicySnapshotBaseVersion() int64 {
	if s.hasFence && s.fenceDirty != nil && !*s.fenceDirty {
		return s.fenceBase
	}
	return 0
}

func (s *Store) markDirty() {
	if s.fenceDirty != nil {
		*s.fenceDirty = true
	}
}

func (s *Store) readState() *memstate.State {
	if s.tx != nil {
		return s.tx
	}
	return s.root.cur.Load()
}

// mutate runs fn against a writable copy-on-write State.
// Writes attempted inside a WithSnapshot handle fail closed with store.ErrReadOnlySnapshot.
func (s *Store) mutate(ctx context.Context, dirtyPolicy bool, fn func(*memstate.State) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.readOnly {
		return store.ErrReadOnlySnapshot
	}
	if s.tx != nil {
		if err := fn(s.tx); err != nil {
			return err
		}
		if dirtyPolicy {
			s.markDirty()
		}
		return nil
	}
	if err := s.root.writer.Acquire(ctx); err != nil {
		return err
	}
	defer s.root.writer.Release()
	draft := s.root.cur.Load().CloneShallow()
	if err := fn(draft); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	draft.Freeze()
	s.root.cur.Store(draft)
	return nil
}
