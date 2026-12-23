package policy

import (
	"context"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// CheckPreloaded owns one committed read snapshot for both authentication
// and policy. Matching PolicyVersion alone cannot validate accounts (e.g.
// lockout writes do not advance it). The trusted verifier must read from
// the supplied tx; no request context or cross-transaction cache is used.
func (e *Engine) CheckPreloaded(ctx context.Context, verify func(storage.Store) (authz.PolicyRequest, domainid.Account, bool, error)) (bool, error) {
	var allowed bool
	err := e.store.WithSnapshot(ctx, func(tx storage.Store) error {
		req, acc, present, err := verify(tx)
		if err != nil || !present {
			return err
		}
		// Reuse compiled policy only on exact equality with the revision read
		// inside this same transaction, never a process-local version hint.
		snap, state, err := e.loadSnapshotObserved(ctx, tx, true)
		if err != nil {
			e.observeEvaluation("error", state)
			return err
		}
		var cache map[accountCacheKey]*domainid.Account
		if acc.ID != "" && acc.RealmID != "" && acc.ID == req.Principal.AccountID && acc.RealmID == req.Principal.RealmID {
			cache = map[accountCacheKey]*domainid.Account{{realmID: acc.RealmID, accountID: acc.ID}: &acc}
		}
		dec, err := e.evaluateWithSnapshot(ctx, tx, snap, req, nil, cache, false, false)
		e.observeDecision(dec, err, state)
		allowed = dec.Allowed
		return err
	})
	return allowed && err == nil, err
}
