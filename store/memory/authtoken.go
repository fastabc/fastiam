package memory

import (
	"context"
	"time"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

func (s *Store) PutPasswordReset(ctx context.Context, reset domainid.PasswordReset) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.PutPasswordReset(reset) })
}

func (s *Store) ConsumePasswordReset(ctx context.Context, realmID, tokenHash string, now time.Time) (string, error) {
	var accountID string
	err := s.mutate(ctx, false, func(st *memstate.State) error {
		var err error
		accountID, err = st.ConsumePasswordReset(realmID, tokenHash, now)
		return err
	})
	return accountID, err
}

func (s *Store) DeletePasswordResets(ctx context.Context, realmID, accountID string) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { st.DeletePasswordResets(realmID, accountID); return nil })
}

func (s *Store) CreateOAuthAuthCode(ctx context.Context, code domainid.OAuthAuthCode) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.CreateOAuthAuthCode(code) })
}

func (s *Store) ConsumeOAuthAuthCode(ctx context.Context, codeHash string, now time.Time) (domainid.OAuthAuthCode, error) {
	var code domainid.OAuthAuthCode
	err := s.mutate(ctx, false, func(st *memstate.State) error {
		var err error
		code, err = st.ConsumeOAuthAuthCode(codeHash, now)
		return err
	})
	return code, err
}

func (s *Store) CreateOAuthAccessToken(ctx context.Context, tok domainid.OAuthAccessToken) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.CreateOAuthAccessToken(tok) })
}

func (s *Store) GetOAuthAccessToken(ctx context.Context, tokenHash string) (domainid.OAuthAccessToken, error) {
	if err := ctx.Err(); err != nil {
		return domainid.OAuthAccessToken{}, err
	}
	return s.readState().GetOAuthAccessToken(tokenHash)
}

func (s *Store) RevokeOAuthAccessToken(ctx context.Context, tokenHash string) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.RevokeOAuthAccessToken(tokenHash) })
}

func (s *Store) RevokeAccountAuthTokens(ctx context.Context, realmID, accountID string) (int64, error) {
	var n int64
	err := s.mutate(ctx, false, func(st *memstate.State) error {
		n = st.RevokeAccountAuthTokens(realmID, accountID)
		return nil
	})
	return n, err
}

func (s *Store) PruneExpiredAuthTokens(ctx context.Context, before time.Time) (int64, error) {
	var n int64
	err := s.mutate(ctx, false, func(st *memstate.State) error {
		n = st.PruneExpiredAuthTokens(before)
		return nil
	})
	return n, err
}
