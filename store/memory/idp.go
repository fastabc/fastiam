package memory

import (
	"context"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

func (s *Store) UpsertIdentityProvider(ctx context.Context, p domainid.IdentityProvider) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.UpsertIdentityProvider(p) })
}

func (s *Store) GetIdentityProvider(ctx context.Context, realmID, id string) (domainid.IdentityProvider, error) {
	if err := ctx.Err(); err != nil {
		return domainid.IdentityProvider{}, err
	}
	return s.readState().GetIdentityProvider(realmID, id)
}

func (s *Store) ListIdentityProviders(ctx context.Context, realmID string) ([]domainid.IdentityProvider, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListIdentityProviders(realmID), nil
}

func (s *Store) DeleteIdentityProvider(ctx context.Context, realmID, id string) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.DeleteIdentityProvider(realmID, id) })
}

func (s *Store) UpsertExternalIdentity(ctx context.Context, ext domainid.ExternalIdentity) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.UpsertExternalIdentity(ext) })
}

func (s *Store) GetExternalIdentity(ctx context.Context, realmID, providerID, issuer, subject string) (domainid.ExternalIdentity, error) {
	if err := ctx.Err(); err != nil {
		return domainid.ExternalIdentity{}, err
	}
	return s.readState().GetExternalIdentity(realmID, providerID, issuer, subject)
}

func (s *Store) ListExternalIdentitiesByAccount(ctx context.Context, realmID, accountID string) ([]domainid.ExternalIdentity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListExternalIdentitiesByAccount(realmID, accountID), nil
}

func (s *Store) DeleteExternalIdentity(ctx context.Context, realmID, accountID, providerID, issuer, subject string) error {
	return s.mutate(ctx, false, func(st *memstate.State) error {
		return st.DeleteExternalIdentity(realmID, accountID, providerID, issuer, subject)
	})
}
