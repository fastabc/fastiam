package memstate

import (
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

func (st *State) CreateClient(c domainid.Client) error {
	if _, ok := st.Realms[c.RealmID]; !ok {
		return domain.ErrConflict
	}
	k := RealmKey{c.RealmID, c.ID}
	if _, exists := st.Clients[k]; exists {
		return domain.ErrConflict
	}
	c.WorkloadSPIFFEURI = strings.TrimSpace(c.WorkloadSPIFFEURI)
	if c.WorkloadSPIFFEURI != "" {
		for _, other := range st.Clients {
			if other.WorkloadSPIFFEURI == c.WorkloadSPIFFEURI {
				return domain.ErrConflict
			}
		}
	}
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = now
	}
	if c.Revision <= 0 {
		c.Revision = 1
	}
	st.cowClients()
	st.Clients[k] = c.Clone()
	st.emit("clients", c.RealmID+"/"+c.ID, false)
	return nil
}

func (st *State) GetClient(realmID, id string) (domainid.Client, error) {
	c, ok := st.Clients[RealmKey{realmID, id}]
	if !ok {
		return domainid.Client{}, domain.ErrNotFound
	}
	return c.Clone(), nil
}

func (st *State) GetClientBySPIFFEURI(spiffeURI string) (domainid.Client, error) {
	uri := strings.TrimSpace(spiffeURI)
	if uri == "" {
		return domainid.Client{}, domain.ErrNotFound
	}
	for _, c := range st.Clients {
		if c.WorkloadSPIFFEURI == uri {
			return c.Clone(), nil
		}
	}
	return domainid.Client{}, domain.ErrNotFound
}

func (st *State) ListClients(realmID string) []domainid.Client {
	var out []domainid.Client
	for _, c := range st.Clients {
		if realmID == "" || c.RealmID == realmID {
			out = append(out, c.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (st *State) UpdateClient(c domainid.Client) error {
	k := RealmKey{c.RealmID, c.ID}
	existing, ok := st.Clients[k]
	if !ok {
		return domain.ErrNotFound
	}
	c.WorkloadSPIFFEURI = strings.TrimSpace(c.WorkloadSPIFFEURI)
	if c.WorkloadSPIFFEURI != "" {
		for okKey, other := range st.Clients {
			if okKey != k && other.WorkloadSPIFFEURI == c.WorkloadSPIFFEURI {
				return domain.ErrConflict
			}
		}
	}
	c.CreatedAt = existing.CreatedAt
	c.Revision = existing.Revision + 1
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = time.Now().UTC()
	}
	st.cowClients()
	st.Clients[k] = c.Clone()
	st.emit("clients", c.RealmID+"/"+c.ID, false)
	return nil
}

func (st *State) DeleteClient(realmID, id string) error {
	k := RealmKey{realmID, id}
	if _, ok := st.Clients[k]; !ok {
		return domain.ErrNotFound
	}
	st.cowClients()
	delete(st.Clients, k)
	st.emit("clients", realmID+"/"+id, true)
	// Cascade delete OAuth authorization codes and access tokens owned by this client.
	for h, code := range st.AuthCodes {
		if code.RealmID == realmID && code.ClientID == id {
			st.cowAuthCodes()
			delete(st.AuthCodes, h)
			st.emit("auth_codes", h, true)
		}
	}
	for h, tok := range st.AccessTokens {
		if tok.RealmID == realmID && tok.ClientID == id {
			st.cowAccessTokens()
			delete(st.AccessTokens, h)
			st.emit("access_tokens", h, true)
		}
	}
	return nil
}
