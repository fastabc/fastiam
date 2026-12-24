package memory

import (
	"context"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

func (s *Store) CreateAccount(ctx context.Context, a domainid.Account) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.CreateAccount(a) })
}

func (s *Store) GetAccount(ctx context.Context, realmID, accountID string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	return s.readState().GetAccount(realmID, accountID)
}

func (s *Store) GetAccountByID(ctx context.Context, accountID string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	return s.readState().GetAccountByID(accountID)
}

func (s *Store) GetAccountByEmail(ctx context.Context, realmID, email string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	return s.readState().GetAccountByEmail(realmID, email)
}

func (s *Store) GetAccountByUsername(ctx context.Context, realmID, username string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	return s.readState().GetAccountByUsername(realmID, username)
}

func (s *Store) LockAccountForLogin(ctx context.Context, realmID, identifier string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	if s.readOnly {
		return domainid.Account{}, store.ErrReadOnlySnapshot
	}
	return s.readState().LockAccountForLogin(realmID, identifier)
}

func (s *Store) PageAccounts(ctx context.Context, f store.AccountFilter) (domain.Page[domainid.Account], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domainid.Account]{}, err
	}
	return s.readState().PageAccounts(f), nil
}

func (s *Store) UpdateAccount(ctx context.Context, a domainid.Account) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.UpdateAccount(a) })
}

func (s *Store) SetAccountLastLogin(ctx context.Context, realmID, accountID string, at time.Time, ip, method string) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.SetAccountLastLogin(realmID, accountID, at, ip, method) })
}

func (s *Store) SetAccountLoginAttempts(ctx context.Context, realmID, accountID string, failures int, failedAt, lockUntil *time.Time) error {
	return s.mutate(ctx, false, func(st *memstate.State) error {
		return st.SetAccountLoginAttempts(realmID, accountID, failures, failedAt, lockUntil)
	})
}

func (s *Store) DeleteAccount(ctx context.Context, realmID, accountID string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.DeleteAccount(realmID, accountID) })
}

func (s *Store) CreateGroup(ctx context.Context, g domainid.Group) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.CreateGroup(g) })
}

func (s *Store) GetGroup(ctx context.Context, realmID, groupID string) (domainid.Group, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Group{}, err
	}
	return s.readState().GetGroup(realmID, groupID)
}

func (s *Store) ListGroups(ctx context.Context, f store.GroupFilter) ([]domainid.Group, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListGroups(f), nil
}

func (s *Store) UpdateGroup(ctx context.Context, g domainid.Group) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.UpdateGroup(g) })
}

func (s *Store) DeleteGroup(ctx context.Context, realmID, groupID string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.DeleteGroup(realmID, groupID) })
}

func (s *Store) AddGroupMember(ctx context.Context, realmID, groupID, accountID string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.AddGroupMember(realmID, groupID, accountID) })
}

func (s *Store) RemoveGroupMember(ctx context.Context, realmID, groupID, accountID string) error {
	return s.mutate(ctx, true, func(st *memstate.State) error { return st.RemoveGroupMember(realmID, groupID, accountID) })
}

func (s *Store) ListGroupMemberIDs(ctx context.Context, realmID, groupID string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readState().ListGroupMemberIDs(realmID, groupID)
}
