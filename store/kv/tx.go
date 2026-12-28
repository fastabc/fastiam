package kv

import (
	"context"

	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

// kvTx executes 12-port operations inside an in-flight kv.Store transaction or read-only snapshot.
type kvTx struct {
	st         *memstate.State
	readOnly   bool
	fenceDirty *bool
	fenceBase  int64
	hasFence   bool
	onChange   memstate.ChangeHook
}

var _ store.Store = (*kvTx)(nil)

func (t *kvTx) Close() error { return nil }

func (t *kvTx) PolicySnapshotBaseVersion() int64 {
	if t.hasFence && t.fenceDirty != nil && !*t.fenceDirty {
		return t.fenceBase
	}
	return 0
}

func (t *kvTx) markDirty() {
	if t.fenceDirty != nil {
		*t.fenceDirty = true
	}
}

func (t *kvTx) writeCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.readOnly {
		return store.ErrReadOnlySnapshot
	}
	return nil
}

type bufferedChange struct {
	col     string
	key     string
	deleted bool
}

func (t *kvTx) WithTx(ctx context.Context, fn func(store.Store) error) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	draft := t.st.CloneShallow()
	var buf []bufferedChange
	hook := func(col, key string, deleted bool) {
		buf = append(buf, bufferedChange{col: col, key: key, deleted: deleted})
	}
	draft.SetChangeHook(hook)
	child := &kvTx{
		st:         draft,
		fenceDirty: t.fenceDirty,
		fenceBase:  t.fenceBase,
		hasFence:   t.hasFence,
		onChange:   hook,
	}
	if err := fn(child); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	draft.SetChangeHook(t.onChange)
	*t.st = *draft
	if t.onChange != nil {
		for _, ev := range buf {
			t.onChange(ev.col, ev.key, ev.deleted)
		}
	}
	return nil
}

func (t *kvTx) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := fn(&kvTx{st: t.st, readOnly: true}); err != nil {
		return err
	}
	return ctx.Err()
}

func (t *kvTx) WithPolicyTx(ctx context.Context, fn func(store.Store) error) (int64, error) {
	if err := t.writeCheck(ctx); err != nil {
		return 0, err
	}
	err := t.WithTx(ctx, func(tx store.Store) error {
		child := tx.(*kvTx)
		child.st.PolicyVersion++
		child.markDirty()
		return fn(child)
	})
	if err != nil {
		return 0, err
	}
	return t.st.PolicyVersion, nil
}

func (t *kvTx) WithPolicyFence(ctx context.Context, fn func(store.Store) error) (int64, error) {
	return t.WithPolicyTx(ctx, fn)
}

func (t *kvTx) PolicyVersion(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return t.st.PolicyVersion, nil
}

func (t *kvTx) BumpPolicyVersion(ctx context.Context) (int64, error) {
	return t.WithPolicyTx(ctx, func(store.Store) error { return nil })
}
