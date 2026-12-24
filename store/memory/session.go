package memory

import (
	"context"
	"time"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

func (s *Store) CreateSession(ctx context.Context, sess domainid.Session) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.CreateSession(sess) })
}

func (s *Store) GetSession(ctx context.Context, realmID, id string) (domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Session{}, err
	}
	return s.readState().GetSession(realmID, id)
}

func (s *Store) GetSessionByTokenHash(ctx context.Context, tokenHash string) (domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Session{}, err
	}
	return s.readState().GetSessionByTokenHash(tokenHash)
}

func (s *Store) ListAccountSessions(ctx context.Context, realmID, accountID string) ([]domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListAccountSessions(realmID, accountID), nil
}

func (s *Store) TouchSession(ctx context.Context, id string, at, cutoff time.Time) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { st.TouchSession(id, at, cutoff); return nil })
}

func (s *Store) RevokeSession(ctx context.Context, realmID, id string) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.RevokeSession(realmID, id) })
}

func (s *Store) RevokeAllAccountSessions(ctx context.Context, realmID, accountID string) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { st.RevokeAllAccountSessions(realmID, accountID); return nil })
}

func (s *Store) PruneExpiredSessions(ctx context.Context, before time.Time) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { st.PruneExpiredSessions(before); return nil })
}
