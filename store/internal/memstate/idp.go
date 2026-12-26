package memstate

import (
	"sort"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

func (st *State) UpsertIdentityProvider(p domainid.IdentityProvider) error {
	if _, ok := st.Realms[p.RealmID]; !ok {
		return domain.ErrConflict
	}
	k := RealmKey{p.RealmID, p.ID}
	now := time.Now().UTC()
	if existing, ok := st.IdPs[k]; ok {
		p.CreatedAt = existing.CreatedAt
	} else if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = now
	}
	st.cowIdPs()
	st.IdPs[k] = p.Clone()
	st.emit("idps", p.RealmID+"/"+p.ID, false)
	return nil
}

func (st *State) GetIdentityProvider(realmID, id string) (domainid.IdentityProvider, error) {
	p, ok := st.IdPs[RealmKey{realmID, id}]
	if !ok {
		return domainid.IdentityProvider{}, domain.ErrNotFound
	}
	return p.Clone(), nil
}

func (st *State) ListIdentityProviders(realmID string) []domainid.IdentityProvider {
	var out []domainid.IdentityProvider
	for _, p := range st.IdPs {
		if realmID == "" || p.RealmID == realmID {
			out = append(out, p.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (st *State) DeleteIdentityProvider(realmID, id string) error {
	k := RealmKey{realmID, id}
	if _, ok := st.IdPs[k]; !ok {
		return domain.ErrNotFound
	}
	st.cowIdPs()
	delete(st.IdPs, k)
	st.emit("idps", realmID+"/"+id, true)
	return nil
}

func (st *State) UpsertExternalIdentity(ext domainid.ExternalIdentity) error {
	if ext.CreatedAt.IsZero() {
		ext.CreatedAt = time.Now().UTC()
	}
	key := ExtIDHash(ext.RealmID, ext.ProviderID, ext.Issuer, ext.Subject)
	if current, ok := st.ExtIDs[key]; ok {
		if current.RealmID != ext.RealmID || current.ProviderID != ext.ProviderID || current.Issuer != ext.Issuer || current.Subject != ext.Subject || current.AccountID != ext.AccountID {
			return domain.ErrConflict
		}
		ext.CreatedAt = current.CreatedAt
	}
	st.cowExtIDs()
	st.ExtIDs[key] = ext
	st.emit("ext_ids", key, false)
	return nil
}

func (st *State) GetExternalIdentity(realmID, providerID, issuer, subject string) (domainid.ExternalIdentity, error) {
	key := ExtIDHash(realmID, providerID, issuer, subject)
	ext, ok := st.ExtIDs[key]
	if !ok {
		return domainid.ExternalIdentity{}, domain.ErrNotFound
	}
	if ext.RealmID != realmID || ext.ProviderID != providerID || ext.Issuer != issuer || ext.Subject != subject {
		return domainid.ExternalIdentity{}, domain.ErrConflict
	}
	return ext, nil
}

func (st *State) ListExternalIdentitiesByAccount(realmID, accountID string) []domainid.ExternalIdentity {
	var out []domainid.ExternalIdentity
	for _, ext := range st.ExtIDs {
		if ext.RealmID == realmID && ext.AccountID == accountID {
			out = append(out, ext)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ProviderID != out[j].ProviderID {
			return out[i].ProviderID < out[j].ProviderID
		}
		if out[i].Issuer != out[j].Issuer {
			return out[i].Issuer < out[j].Issuer
		}
		return out[i].Subject < out[j].Subject
	})
	return out
}

func (st *State) DeleteExternalIdentity(realmID, accountID, providerID, issuer, subject string) error {
	key := ExtIDHash(realmID, providerID, issuer, subject)
	ext, ok := st.ExtIDs[key]
	if !ok || ext.RealmID != realmID || ext.AccountID != accountID || ext.ProviderID != providerID || ext.Issuer != issuer || ext.Subject != subject {
		return domain.ErrNotFound
	}
	st.cowExtIDs()
	delete(st.ExtIDs, key)
	st.emit("ext_ids", key, true)
	return nil
}
