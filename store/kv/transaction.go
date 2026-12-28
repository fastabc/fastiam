package kv

import (
	"context"
	"errors"

	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
)

type writeMode uint8

const (
	writeRegular writeMode = iota
	writePolicyTx
	writePolicyFence
)

func (s *Store) writeOp(ctx context.Context, mode writeMode, fn func(store.Store) error) (int64, error) {
	if err := s.acquireWriter(ctx); err != nil {
		return 0, err
	}
	defer s.writer.Release()
	return s.writeLocked(ctx, mode, fn)
}

// writeLocked is used by callbacks and by optimized direct writes when
// initializing a namespace. The caller holds the local writer gate.
func (s *Store) writeLocked(ctx context.Context, mode writeMode, fn func(store.Store) error) (int64, error) {
	base, err := s.consistentState(ctx)
	if err != nil {
		return 0, err
	}

	baseState, baseVersions := base.state, base.versions
	draft := baseState.CloneShallow()
	dirty := make(map[string]bool)
	hook := func(col, key string, deleted bool) {
		dirty[col+"/"+key] = deleted
	}
	draft.SetChangeHook(hook)

	var (
		fenceDirty bool
		txStore    *kvTx
		rev        int64
	)
	switch mode {
	case writePolicyTx:
		base := draft.PolicyVersion
		draft.PolicyVersion++
		txStore = &kvTx{st: draft, fenceDirty: &fenceDirty, fenceBase: base, hasFence: true, onChange: hook}
	case writePolicyFence:
		base := draft.PolicyVersion
		txStore = &kvTx{st: draft, fenceDirty: &fenceDirty, fenceBase: base, hasFence: true, onChange: hook}
	default: // WithTx / single write
		txStore = &kvTx{st: draft, onChange: hook}
	}

	if err := fn(txStore); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if mode == writePolicyFence && fenceDirty {
		draft.PolicyVersion++
	}
	if mode == writePolicyTx || (mode == writePolicyFence && fenceDirty) {
		rev = draft.PolicyVersion
	}
	if draft.PolicyVersion < baseState.PolicyVersion {
		return 0, errors.New("kv: policy revision decreased")
	}

	changes := make(map[string][]byte, len(dirty)+1)
	expected := make(map[string]int64, len(dirty)+1)
	for relKey := range dirty {
		fullKey := s.prefix + relKey
		expected[fullKey] = baseVersions[fullKey]
		raw, exists, err := encodeDirtyKey(draft, relKey)
		if err != nil {
			return 0, err
		}
		if exists {
			changes[fullKey] = raw
		} else if baseVersions[fullKey] != 0 {
			changes[fullKey] = nil
		} else {
			// Created and deleted within the same tx: nothing to commit.
			delete(expected, fullKey)
		}
	}
	if mode != writeRegular || draft.PolicyVersion != baseState.PolicyVersion {
		if mode == writePolicyTx || draft.PolicyVersion != baseState.PolicyVersion || len(changes) > 0 {
			expected[s.revKey()] = baseVersions[s.revKey()]
		}
		if draft.PolicyVersion != baseState.PolicyVersion {
			changes[s.revKey()] = encodeRevision(draft.PolicyVersion)
		}
	}
	if len(changes) == 0 {
		return rev, nil
	}
	// New KV stores start with a logical platform root in memstate. Persist
	// that immutable root alongside the first actual write, instead of
	// generating its timestamps with each authoritative snapshot decode.
	// The same CAS transaction protects both initial root and other records.
	rootKey := "scopes/" + authz.RootScopeID
	if full := s.prefix + rootKey; baseVersions[full] == 0 {
		raw, exists, err := encodeDirtyKey(draft, rootKey)
		if err != nil {
			return 0, err
		}
		if !exists {
			return 0, errors.New("kv: platform root missing from committed state")
		}
		expected[full] = 0
		changes[full] = raw
	}
	if err := s.commitAtEpoch(ctx, base.epoch, expected, changes); err != nil {
		return 0, err
	}
	// Drain our own committed Watch events immediately so the local mirror is fresh.
	s.mirrorMu.Lock()
	if s.mirrorSynced && s.mirrorWatch != nil {
		if err := s.drainCommittedWatchLocked(); err != nil {
			s.resetMirrorLocked()
		}
	}
	s.mirrorMu.Unlock()
	return rev, nil
}

func (s *Store) WithTx(ctx context.Context, fn func(store.Store) error) error {
	_, err := s.writeOp(ctx, writeRegular, fn)
	return err
}

func (s *Store) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	snap, err := s.consistentState(ctx)
	if err != nil {
		return err
	}
	if err := fn(&kvTx{st: snap.state, readOnly: true}); err != nil {
		return err
	}
	return ctx.Err()
}

func (s *Store) WithPolicyTx(ctx context.Context, fn func(store.Store) error) (int64, error) {
	return s.writeOp(ctx, writePolicyTx, fn)
}

func (s *Store) WithPolicyFence(ctx context.Context, fn func(store.Store) error) (int64, error) {
	return s.writeOp(ctx, writePolicyFence, fn)
}
