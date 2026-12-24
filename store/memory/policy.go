package memory

import (
	"context"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

func (s *Store) UpsertRole(ctx context.Context, r authz.PolicyRole) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { st.UpsertRole(r); return nil })
}

func (s *Store) GetRole(ctx context.Context, id string) (authz.PolicyRole, error) {
	if err := ctx.Err(); err != nil {
		return authz.PolicyRole{}, err
	}
	return s.readState().GetRole(id)
}

func (s *Store) ListRoles(ctx context.Context, f store.RoleFilter) ([]authz.PolicyRole, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListRoles(f), nil
}

func (s *Store) DeleteRole(ctx context.Context, id string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.DeleteRole(id) })
}

func (s *Store) CreateBinding(ctx context.Context, b authz.PolicyBinding) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.CreateBinding(b) })
}

func (s *Store) GetBinding(ctx context.Context, id string) (authz.PolicyBinding, error) {
	if err := ctx.Err(); err != nil {
		return authz.PolicyBinding{}, err
	}
	return s.readState().GetBinding(id)
}

func (s *Store) ListBindingsByScopes(ctx context.Context, realmID string, scopeIDs []string) ([]authz.PolicyBinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListBindingsByScopes(realmID, scopeIDs), nil
}

func (s *Store) ListAllBindings(ctx context.Context) ([]authz.PolicyBinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListAllBindings(), nil
}

func (s *Store) PageBindings(ctx context.Context, f store.BindingFilter) (domain.Page[authz.PolicyBinding], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[authz.PolicyBinding]{}, err
	}
	return s.readState().PageBindings(f), nil
}

func (s *Store) DeleteBinding(ctx context.Context, id string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.DeleteBinding(id) })
}

func (s *Store) CreateGrant(ctx context.Context, g authz.ResourceGrant) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.CreateGrant(g) })
}

func (s *Store) GetGrant(ctx context.Context, id string) (authz.ResourceGrant, error) {
	if err := ctx.Err(); err != nil {
		return authz.ResourceGrant{}, err
	}
	return s.readState().GetGrant(id)
}

func (s *Store) ListGrantsForResource(ctx context.Context, realmID, scopeID, resourceType, resourceID string) ([]authz.ResourceGrant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListGrantsForResource(realmID, scopeID, resourceType, resourceID), nil
}

func (s *Store) PageGrants(ctx context.Context, f store.GrantFilter) (domain.Page[authz.ResourceGrant], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[authz.ResourceGrant]{}, err
	}
	return s.readState().PageGrants(f), nil
}

func (s *Store) DeleteGrant(ctx context.Context, id string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.DeleteGrant(id) })
}
