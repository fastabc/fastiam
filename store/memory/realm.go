package memory

import (
	"context"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

func (s *Store) CreateRealm(ctx context.Context, r domainid.Realm) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.CreateRealm(r) })
}

func (s *Store) GetRealm(ctx context.Context, id string) (domainid.Realm, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Realm{}, err
	}
	return s.readState().GetRealm(id)
}

func (s *Store) ListRealms(ctx context.Context) ([]domainid.Realm, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListRealms(), nil
}

func (s *Store) UpdateRealm(ctx context.Context, r domainid.Realm) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.UpdateRealm(r) })
}

func (s *Store) DeleteRealm(ctx context.Context, id string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.DeleteRealm(id) })
}
