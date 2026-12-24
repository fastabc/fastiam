package memstate

import (
	"sort"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
)

func (st *State) CreateRealm(r domainid.Realm) error {
	if _, retired := st.RetiredRealms[r.ID]; retired {
		return store.ErrRealmRetired
	}
	if _, exists := st.Realms[r.ID]; exists {
		return domain.ErrConflict
	}
	if r.ID != domainid.SystemRealmID && st.RealmHasDependencies(r.ID) {
		return store.ErrRealmNotEmpty
	}
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = now
	}
	st.cowRealms()
	st.Realms[r.ID] = r.Clone()
	st.emit("realms", r.ID, false)
	return nil
}

func (st *State) GetRealm(id string) (domainid.Realm, error) {
	r, ok := st.Realms[id]
	if !ok {
		return domainid.Realm{}, domain.ErrNotFound
	}
	return r.Clone(), nil
}

func (st *State) ListRealms() []domainid.Realm {
	out := make([]domainid.Realm, 0, len(st.Realms))
	for _, r := range st.Realms {
		out = append(out, r.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (st *State) UpdateRealm(r domainid.Realm) error {
	existing, ok := st.Realms[r.ID]
	if !ok {
		return domain.ErrNotFound
	}
	r.CreatedAt = existing.CreatedAt
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = time.Now().UTC()
	}
	st.cowRealms()
	st.Realms[r.ID] = r.Clone()
	st.emit("realms", r.ID, false)
	return nil
}

func (st *State) DeleteRealm(id string) error {
	r, ok := st.Realms[id]
	if !ok {
		return domain.ErrNotFound
	}
	if r.System || r.ID == domainid.SystemRealmID {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	// Clean expired short-lived auth tokens before enforcing empty-realm checks (matching store/gorm).
	for k, c := range st.AuthCodes {
		if c.RealmID == id && !c.ExpiresAt.After(now) {
			st.cowAuthCodes()
			delete(st.AuthCodes, k)
			st.emit("auth_codes", k, true)
		}
	}
	for k, t := range st.AccessTokens {
		if t.RealmID == id && !t.ExpiresAt.After(now) {
			st.cowAccessTokens()
			delete(st.AccessTokens, k)
			st.emit("access_tokens", k, true)
		}
	}
	for k, pr := range st.PasswordResets {
		if pr.RealmID == id && !pr.ExpiresAt.After(now) {
			st.cowPasswordResets()
			delete(st.PasswordResets, k)
			st.emit("password_resets", k, true)
		}
	}
	if st.RealmHasDependencies(id) {
		return store.ErrRealmNotEmpty
	}
	st.cowRealms()
	delete(st.Realms, id)
	st.emit("realms", id, true)
	st.cowRetiredRealms()
	st.RetiredRealms[id] = now
	st.emit("retired_realms", id, false)
	return nil
}

// RealmHasDependencies reports whether any of the 12 realm-partitioned collections still reference realmID.
func (st *State) RealmHasDependencies(realmID string) bool {
	for _, a := range st.Accounts {
		if a.RealmID == realmID {
			return true
		}
	}
	for _, c := range st.Clients {
		if c.RealmID == realmID {
			return true
		}
	}
	for _, p := range st.IdPs {
		if p.RealmID == realmID {
			return true
		}
	}
	for _, ext := range st.ExtIDs {
		if ext.RealmID == realmID {
			return true
		}
	}
	for _, g := range st.Groups {
		if g.RealmID == realmID {
			return true
		}
	}
	for _, r := range st.Roles {
		if r.RealmID == realmID {
			return true
		}
	}
	for _, b := range st.Bindings {
		if b.RealmID == realmID {
			return true
		}
	}
	for _, gr := range st.Grants {
		if gr.RealmID == realmID {
			return true
		}
	}
	for _, inv := range st.Invitations {
		if inv.RealmID == realmID {
			return true
		}
	}
	for _, sess := range st.Sessions {
		if sess.RealmID == realmID {
			return true
		}
	}
	for _, cr := range st.Credentials {
		if cr.RealmID == realmID {
			return true
		}
	}
	for _, c := range st.AuthCodes {
		if c.RealmID == realmID {
			return true
		}
	}
	for _, t := range st.AccessTokens {
		if t.RealmID == realmID {
			return true
		}
	}
	for _, pr := range st.PasswordResets {
		if pr.RealmID == realmID {
			return true
		}
	}
	return false
}
