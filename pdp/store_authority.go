package pdp

import (
	"context"
	"errors"
	"maps"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/pdp/decision"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store"
)

// TokenAuthenticator verifies a raw Bearer token across Realms and resolves an immutable Principal.
type TokenAuthenticator interface {
	AuthenticateAnyToken(ctx context.Context, rawToken string) (domainid.Principal, error)
}

// StoreTokenAuthenticator verifies a raw Bearer token on an already-open consistent store.Store
// snapshot to keep verification atomic and avoid single-connection SQLite deadlocks.
type StoreTokenAuthenticator interface {
	AuthenticateAnyTokenOnStore(ctx context.Context, st store.Store, rawToken string) (domainid.Principal, error)
}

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

func isPDPAuthRejection(err error) bool {
	return errors.Is(err, decision.ErrUnauthorized) ||
		errors.Is(err, iam.ErrUnauthorized) ||
		errors.Is(err, iam.ErrInvalidCredentials) ||
		errors.Is(err, iam.ErrSessionExpired) ||
		errors.Is(err, iam.ErrTokenExpired) ||
		errors.Is(err, iam.ErrInvalidToken) ||
		errors.Is(err, iam.ErrRealmMismatch) ||
		errors.Is(err, iam.ErrSessionBindingMismatch) ||
		errors.Is(err, iam.ErrAccountInactive) ||
		errors.Is(err, iam.ErrAccountLocked) ||
		errors.Is(err, iam.ErrAccountExpired) ||
		errors.Is(err, iam.ErrRealmDisabled) ||
		errors.Is(err, iam.ErrInvalidAccessToken) ||
		errors.Is(err, iam.ErrClientDisabled) ||
		errors.Is(err, iam.ErrClientNotFound) ||
		errors.Is(err, iam.ErrForbidden)
}

func (a *storeAuthority) Evaluate(ctx context.Context, clientURI, token string, checks []decision.CheckInput) ([]decision.Decision, int64, error) {
	storeAuthn, hasStoreAuth := a.authn.(StoreTokenAuthenticator)

	// When the authenticator does not support snapshot-bound authentication,
	// verify the workload mTLS client and allowed permissions BEFORE calling
	// AuthenticateAnyToken so untrusted workloads cannot trigger token verification
	// side effects (e.g. TouchSession) and we avoid holding a snapshot open across
	// external auth calls (which could deadlock single-connection SQLite).
	var (
		prePrincipal domainid.Principal
		preAuthErr   error
	)
	if !hasStoreAuth {
		client, err := a.store.GetClientBySPIFFEURI(ctx, clientURI)
		if errors.Is(err, domain.ErrNotFound) {
			return nil, 0, decision.ErrForbidden
		}
		if err != nil {
			return nil, 0, err
		}
		if !client.Enabled || len(client.AllowedPermissions) == 0 {
			return nil, 0, decision.ErrForbidden
		}
		for _, q := range checks {
			if !policy.MatchAnyPattern(client.AllowedPermissions, q.Permission) {
				return nil, 0, decision.ErrForbidden
			}
		}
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
		for _, q := range checks {
			if !policy.MatchAnyPattern(client.AllowedPermissions, q.Permission) {
				return decision.ErrForbidden
			}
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
			if errors.Is(authErr, context.Canceled) || errors.Is(authErr, context.DeadlineExceeded) {
				return authErr
			}
			if isPDPAuthRejection(authErr) {
				return decision.ErrUnauthorized
			}
			return decision.ErrUnavailable
		}
		if principal.AccountID == "" || principal.RealmID == "" {
			return decision.ErrUnauthorized
		}
		// Strict fail-closed multi-realm isolation.
		if client.RealmID == "" || principal.RealmID != client.RealmID {
			return decision.ErrUnauthorized
		}
		principal.ClientID = client.ID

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

		decs, rev, err := a.engine.CheckDecisionsOnSnapshot(ctx, tx, reqs)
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
