package policy

import (
	"context"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// CheckMany evaluates an ordered batch without collecting traces or reasons.
// All decisions share one committed snapshot and one account read per actor.
func (e *Engine) CheckMany(ctx context.Context, reqs []authz.PolicyRequest) ([]bool, error) {
	if len(reqs) == 0 {
		return nil, ctx.Err()
	}
	var out []bool
	err := e.store.WithSnapshot(ctx, func(tx storage.Store) error {
		var err error
		out, err = e.CheckManyOnSnapshot(ctx, tx, reqs)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CheckManyOnSnapshot shares the caller's read-only committed snapshot. Do
// not use on writable transactions: equal revisions do not include pending writes.
func (e *Engine) CheckManyOnSnapshot(ctx context.Context, tx storage.Store, reqs []authz.PolicyRequest) ([]bool, error) {
	if len(reqs) == 0 {
		return nil, ctx.Err()
	}
	snap, cacheState, err := e.loadSnapshotObserved(ctx, tx, true)
	if err != nil {
		e.observeEvaluation("error", cacheState)
		return nil, err
	}
	return e.checkManyWithSnapshot(ctx, tx, reqs, snap, cacheState)
}

// CheckManyOnTx evaluates one ordered batch inside the caller's writer fence.
// Never publish or join a compilation from a writable transaction.
func (e *Engine) CheckManyOnTx(ctx context.Context, tx storage.Store, reqs []authz.PolicyRequest) ([]bool, error) {
	if len(reqs) == 0 {
		return nil, ctx.Err()
	}
	var base int64
	if p, ok := tx.(SnapshotBaseVersionProvider); ok {
		base = p.PolicySnapshotBaseVersion()
	}
	snap, cacheState, err := e.loadSnapshotForTxObserved(ctx, tx, base)
	if err != nil {
		e.observeEvaluation("error", cacheState)
		return nil, err
	}
	return e.checkManyWithSnapshot(ctx, tx, reqs, snap, cacheState)
}

func (e *Engine) checkManyWithSnapshot(ctx context.Context, tx storage.Store, reqs []authz.PolicyRequest, snap *policySnapshot, cacheState string) ([]bool, error) {
	out := make([]bool, len(reqs))
	accounts := make(map[accountCacheKey]*domainid.Account, 1)
	now := time.Now().UTC()
	for i, req := range reqs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if req.Now.IsZero() {
			req.Now = now
		}
		dec, err := e.evaluateWithSnapshot(ctx, tx, snap, req, nil, accounts, false, false)
		e.observeDecision(dec, err, cacheState)
		if err != nil {
			return nil, err
		}
		out[i] = dec.Allowed
	}
	return out, nil
}
