package memory

import (
	"context"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

func (s *Store) CreateClient(ctx context.Context, c domainid.Client) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.CreateClient(c) })
}

func (s *Store) GetClient(ctx context.Context, realmID, id string) (domainid.Client, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Client{}, err
	}
	return s.readState().GetClient(realmID, id)
}

func (s *Store) GetClientBySPIFFEURI(ctx context.Context, spiffeURI string) (domainid.Client, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Client{}, err
	}
	return s.readState().GetClientBySPIFFEURI(spiffeURI)
}

func (s *Store) ListClients(ctx context.Context, realmID string) ([]domainid.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListClients(realmID), nil
}

func (s *Store) UpdateClient(ctx context.Context, c domainid.Client) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.UpdateClient(c) })
}

func (s *Store) DeleteClient(ctx context.Context, realmID, id string) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.DeleteClient(realmID, id) })
}
