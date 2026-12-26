package kv

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

// Read account and realm state directly; asynchronous watch delivery cannot
// establish whether either is still enabled when authenticating a request.
func (s *Store) identityEntry(ctx context.Context, collection, id string) (Entry, error) {
	if err := ctx.Err(); err != nil {
		return Entry{}, err
	}
	if s.initErr != nil {
		return Entry{}, s.initErr
	}
	if strings.TrimSpace(id) == "" || strings.Contains(id, "/") {
		return Entry{}, domain.ErrNotFound
	}
	return s.backend.Get(ctx, s.prefix+collection+"/"+id)
}

func (s *Store) GetRealm(ctx context.Context, id string) (domainid.Realm, error) {
	entry, err := s.identityEntry(ctx, "realms", id)
	if err != nil {
		return domainid.Realm{}, err
	}
	var r domainid.Realm
	if err := json.Unmarshal(entry.Value, &r); err != nil {
		return domainid.Realm{}, err
	}
	if r.ID != id {
		return domainid.Realm{}, domain.ErrNotFound
	}
	return r, nil
}

func (s *Store) GetAccount(ctx context.Context, realmID, id string) (domainid.Account, error) {
	a, err := s.GetAccountByID(ctx, id)
	if err != nil {
		return domainid.Account{}, err
	}
	if strings.TrimSpace(realmID) == "" || a.RealmID != realmID {
		return domainid.Account{}, domain.ErrNotFound
	}
	return a, nil
}

func (s *Store) GetAccountByID(ctx context.Context, id string) (domainid.Account, error) {
	entry, err := s.identityEntry(ctx, "accounts", id)
	if err != nil {
		return domainid.Account{}, err
	}
	var r accountRecord
	if err := json.Unmarshal(entry.Value, &r); err != nil {
		return domainid.Account{}, err
	}
	if r.ID != id {
		return domainid.Account{}, domain.ErrNotFound
	}
	r.Account.FailedLoginAttempts = r.FailedLoginAttempts
	r.Account.LastLoginFailureAt = r.LastLoginFailureAt
	return r.Account, nil
}

// These reads consult the authority rather than a watch hint: a disable, unlink
// or revocation must already be visible to a subsequent authentication lookup.
func (s *Store) readAuthRecord(ctx context.Context, key string, fn func(store.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.initErr != nil {
		return s.initErr
	}
	if !isOwnedRelKey(key) {
		return domain.ErrNotFound
	}
	entry, err := s.backend.Get(ctx, s.prefix+key)
	if err != nil {
		return err
	}
	state := memstate.New()
	if err := applyKVRecord(state, key, entry.Value, false); err != nil {
		return err
	}
	return fn(&kvTx{st: state, readOnly: true})
}

// readAuthCollection only scans the single collection needed for a secondary lookup.
func (s *Store) readAuthCollection(ctx context.Context, collection string, fn func(store.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.initErr != nil {
		return s.initErr
	}
	if _, local := s.backend.(*MemoryBackend); local {
		return s.readOp(ctx, fn) // the mirror is drained under the backend commit lock
	}
	prefix := collection + "/"
	entries, err := s.backend.List(ctx, s.prefix+prefix)
	if err != nil {
		return err
	}
	state := memstate.New()
	for _, entry := range entries {
		rel := strings.TrimPrefix(entry.Key, s.prefix)
		if strings.HasPrefix(rel, prefix) && isOwnedRelKey(rel) {
			if err := applyKVRecord(state, rel, entry.Value, false); err != nil {
				return err
			}
		}
	}
	return fn(&kvTx{st: state, readOnly: true})
}
