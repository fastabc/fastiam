package memory

import (
	"context"

	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

func (s *Store) CreateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.CreateScopeNode(n) })
}

func (s *Store) GetScopeNode(ctx context.Context, id string) (authz.ScopeNode, error) {
	if err := ctx.Err(); err != nil {
		return authz.ScopeNode{}, err
	}
	return s.readState().GetScopeNode(id)
}

func (s *Store) GetScopeNodesByIDs(ctx context.Context, ids []string) ([]authz.ScopeNode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().GetScopeNodesByIDs(ids), nil
}

func (s *Store) ListScopeNodes(ctx context.Context, f store.ScopeFilter) ([]authz.ScopeNode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListScopeNodes(f), nil
}

func (s *Store) UpdateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.UpdateScopeNode(n) })
}

func (s *Store) MoveScopeSubtree(ctx context.Context, nodeID, newParentID string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.MoveScopeSubtree(nodeID, newParentID) })
}

func (s *Store) SoftDeleteScopeNode(ctx context.Context, id string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.SoftDeleteScopeNode(id) })
}

func (s *Store) RestoreScopeNode(ctx context.Context, id string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.RestoreScopeNode(id) })
}

func (s *Store) PurgeScopeNode(ctx context.Context, id string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.PurgeScopeNode(id) })
}
