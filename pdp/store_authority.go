package pdp

import (
	"context"
	"errors"
	"maps"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/pdp/decision"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store"
)

type storeAuthority struct {
	store  store.Store
	engine *policy.Engine
	authn  TokenAuthenticator
}

// NewStoreService constructs a DecisionService backed by st, engine, and authn.
func NewStoreService(st store.Store, engine *policy.Engine, authn TokenAuthenticator, opts ...Option) (*DecisionService, error) {
	return NewObservedStoreService(st, engine, authn, nil, opts...)
}

// NewObservedStoreService wraps snapshot evaluation without altering fail-closed semantics.
func NewObservedStoreService(
	st store.Store,
	engine *policy.Engine,
	authn TokenAuthenticator,
	wrap func(decision.Authority) (decision.Authority, error),
	opts ...Option,
) (*DecisionService, error) {
	if st == nil || engine == nil || authn == nil {
		return nil, decision.ErrInvalid
	}
	var authority decision.Authority = &storeAuthority{store: st, engine: engine, authn: authn}
	if wrap != nil {
		var err error
		authority, err = wrap(authority)
		if err != nil {
			return nil, err
		}
	}
	return New(authority, opts...)
}

func (a *storeAuthority) Evaluate(ctx context.Context, clientURI, token string, checks []decision.CheckInput) ([]decision.Decision, int64, error) {
	storeAuthn, hasStoreAuth := a.authn.(StoreTokenAuthenticator)
	var (
		prePrincipal domainid.Principal
		preAuthErr   error
	)
	if !hasStoreAuth {
		prePrincipal, preAuthErr = a.authn.AuthenticateAnyToken(ctx, token)
	}

	var revision int64
	results := make([]decision.Decision, len(checks))
	err := a.store.WithSnapshot(ctx, func(tx store.Store) error {
		client, err := tx.GetClientBySPIFFEURI(ctx, clientURI)
		if errors.Is(err, domain.ErrNotFound) {
			return decision.ErrForbidden
		}
		if err != nil {
			return err
		}
		if !client.Enabled || len(client.AllowedPermissions) == 0 {
			return decision.ErrForbidden
		}

		var (
			principal domainid.Principal
			authErr   error
		)
		if hasStoreAuth {
			principal, authErr = storeAuthn.AuthenticateAnyTokenOnStore(ctx, tx, token)
		} else {
			principal, authErr = prePrincipal, preAuthErr
		}
		if authErr != nil {
			if errors.Is(authErr, decision.ErrUnavailable) || errors.Is(authErr, context.Canceled) || errors.Is(authErr, context.DeadlineExceeded) {
				return authErr
			}
			return decision.ErrUnauthorized
		}
		if principal.AccountID == "" || principal.RealmID == "" {
			return decision.ErrUnauthorized
		}
		// Strict fail-closed multi-realm isolation.
		if client.RealmID == "" || principal.RealmID != client.RealmID {
			return decision.ErrUnauthorized
		}
		principal.ClientID = client.ID

		for _, q := range checks {
			if !policy.MatchAnyPattern(client.AllowedPermissions, q.Permission) {
				return decision.ErrForbidden
			}
		}

		now := time.Now().UTC()
		reqs := make([]authz.PolicyRequest, len(checks))
		for i, q := range checks {
			target := authz.EvalTarget{ScopeID: q.ScopeID}
			if q.ResourceType != "" && q.ResourceID != "" {
				target.Resource = &authz.ResourceRef{
					Type:       q.ResourceType,
					ID:         q.ResourceID,
					Attributes: maps.Clone(q.ResourceAttributes),
				}
			}
			reqs[i] = authz.PolicyRequest{
				Principal:  principal,
				Target:     target,
				Permission: q.Permission,
				Now:        now,
			}
		}

		decs, rev, err := a.engine.EvaluateBatchOnSnapshot(ctx, tx, reqs)
		if err != nil {
			return err
		}
		revision = rev
		for i, dec := range decs {
			if dec.Allowed {
				results[i] = decision.Allow
			} else {
				results[i] = decision.Deny
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return results, revision, nil
}
