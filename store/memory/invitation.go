package memory

import (
	"context"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

func (s *Store) CreateInvitation(ctx context.Context, inv domainid.Invitation) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.CreateInvitation(inv) })
}

func (s *Store) GetInvitation(ctx context.Context, realmID, id string) (domainid.Invitation, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Invitation{}, err
	}
	return s.readState().GetInvitation(realmID, id)
}

func (s *Store) GetInvitationByTokenHash(ctx context.Context, tokenHash string) (domainid.Invitation, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Invitation{}, err
	}
	return s.readState().GetInvitationByTokenHash(tokenHash)
}

func (s *Store) PageInvitations(ctx context.Context, f store.InvitationFilter, now time.Time) (domain.Page[domainid.Invitation], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domainid.Invitation]{}, err
	}
	return s.readState().PageInvitations(f, now), nil
}

func (s *Store) ConsumeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.ConsumeInvitation(inv, now) })
}

func (s *Store) RevokeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.RevokeInvitation(inv, now) })
}

func (s *Store) RevokePendingAccountInvitations(ctx context.Context, realmID, accountID, email string, now time.Time) (int64, error) {
	var n int64
	err := s.mutate(ctx, false, func(st *memstate.State) error {
		n = st.RevokePendingAccountInvitations(realmID, accountID, email, now)
		return nil
	})
	return n, err
}

func (s *Store) PruneExpiredInvitations(ctx context.Context, before time.Time) (int64, error) {
	var n int64
	err := s.mutate(ctx, false, func(st *memstate.State) error {
		n = st.PruneExpiredInvitations(before)
		return nil
	})
	return n, err
}
