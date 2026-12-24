package memory

import (
	"context"
	"time"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

func (s *Store) CreateCredential(ctx context.Context, c domainid.Credential) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.CreateCredential(c) })
}

func (s *Store) UpsertCredential(ctx context.Context, c domainid.Credential) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.UpsertCredential(c) })
}

func (s *Store) GetCredential(ctx context.Context, realmID, id string) (domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Credential{}, err
	}
	return s.readState().GetCredential(realmID, id)
}

func (s *Store) GetCredentialBySecretHash(ctx context.Context, credType domainid.CredentialType, secretHash string) (domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Credential{}, err
	}
	return s.readState().GetCredentialBySecretHash(credType, secretHash)
}

func (s *Store) ListCredentials(ctx context.Context, realmID, accountID string, credType domainid.CredentialType) ([]domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListCredentials(realmID, accountID, credType), nil
}

func (s *Store) UpdateCredential(ctx context.Context, c domainid.Credential) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.UpdateCredential(c) })
}

func (s *Store) TouchCredentialUsage(ctx context.Context, id string, at, cutoff time.Time) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { st.TouchCredentialUsage(id, at, cutoff); return nil })
}

func (s *Store) RevokeCredential(ctx context.Context, realmID, id string) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.RevokeCredential(realmID, id) })
}

func (s *Store) DeleteCredential(ctx context.Context, realmID, id string) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.DeleteCredential(realmID, id) })
}
