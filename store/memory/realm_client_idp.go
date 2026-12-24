package memory

import (
	"context"
	"sort"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
)

func (s *Store) CreateRealm(ctx context.Context, r domainid.Realm) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, retired := st.retiredRealms[r.ID]; retired {
		return store.ErrRealmRetired
	}
	if _, exists := st.realms[r.ID]; exists {
		return domain.ErrConflict
	}
	if realmHasDependencies(st, r.ID) {
		return store.ErrRealmNotEmpty
	}
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = now
	}
	st.realms[r.ID] = r.Clone()
	s.markDirty()
	return nil
}

func (s *Store) GetRealm(ctx context.Context, id string) (domainid.Realm, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Realm{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	r, ok := st.realms[id]
	if !ok {
		return domainid.Realm{}, domain.ErrNotFound
	}
	return r.Clone(), nil
}

func (s *Store) ListRealms(ctx context.Context) ([]domainid.Realm, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	out := make([]domainid.Realm, 0, len(st.realms))
	for _, r := range st.realms {
		out = append(out, r.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) UpdateRealm(ctx context.Context, r domainid.Realm) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	existing, ok := st.realms[r.ID]
	if !ok {
		return domain.ErrNotFound
	}
	r.CreatedAt = existing.CreatedAt
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = time.Now().UTC()
	}
	st.realms[r.ID] = r.Clone()
	s.markDirty()
	return nil
}

func (s *Store) DeleteRealm(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	r, ok := st.realms[id]
	if !ok {
		return domain.ErrNotFound
	}
	if r.System {
		return domain.ErrConflict
	}
	if realmHasDependencies(st, id) {
		return store.ErrRealmNotEmpty
	}
	delete(st.realms, id)
	st.retiredRealms[id] = time.Now().UTC()
	s.markDirty()
	return nil
}

func realmHasDependencies(st *state, realmID string) bool {
	for _, a := range st.accounts {
		if a.RealmID == realmID {
			return true
		}
	}
	for _, c := range st.clients {
		if c.RealmID == realmID {
			return true
		}
	}
	for _, p := range st.idps {
		if p.RealmID == realmID {
			return true
		}
	}
	for _, g := range st.groups {
		if g.RealmID == realmID {
			return true
		}
	}
	for _, r := range st.roles {
		if r.RealmID == realmID {
			return true
		}
	}
	for _, b := range st.bindings {
		if b.RealmID == realmID {
			return true
		}
	}
	for _, gr := range st.grants {
		if gr.RealmID == realmID {
			return true
		}
	}
	for _, inv := range st.invitations {
		if inv.RealmID == realmID {
			return true
		}
	}
	for _, sess := range st.sessions {
		if sess.RealmID == realmID {
			return true
		}
	}
	for _, cr := range st.credentials {
		if cr.RealmID == realmID {
			return true
		}
	}
	return false
}

func (s *Store) CreateClient(ctx context.Context, c domainid.Client) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, ok := st.realms[c.RealmID]; !ok {
		return domain.ErrConflict
	}
	if _, exists := st.clients[realmKey{c.RealmID, c.ID}]; exists {
		return domain.ErrConflict
	}
	if c.WorkloadSPIFFEURI != "" {
		for _, other := range st.clients {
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
	st.clients[realmKey{c.RealmID, c.ID}] = c.Clone()
	return nil
}

func (s *Store) GetClient(ctx context.Context, realmID, id string) (domainid.Client, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Client{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	c, ok := st.clients[realmKey{realmID, id}]
	if !ok {
		return domainid.Client{}, domain.ErrNotFound
	}
	return c.Clone(), nil
}

func (s *Store) GetClientBySPIFFEURI(ctx context.Context, spiffeURI string) (domainid.Client, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Client{}, err
	}
	if spiffeURI == "" {
		return domainid.Client{}, domain.ErrNotFound
	}
	st, unlock := s.readLock()
	defer unlock()
	for _, c := range st.clients {
		if c.WorkloadSPIFFEURI == spiffeURI {
			return c.Clone(), nil
		}
	}
	return domainid.Client{}, domain.ErrNotFound
}

func (s *Store) ListClients(ctx context.Context, realmID string) ([]domainid.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var out []domainid.Client
	for _, c := range st.clients {
		if realmID == "" || c.RealmID == realmID {
			out = append(out, c.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) UpdateClient(ctx context.Context, c domainid.Client) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	k := realmKey{c.RealmID, c.ID}
	existing, ok := st.clients[k]
	if !ok {
		return domain.ErrNotFound
	}
	if c.WorkloadSPIFFEURI != "" {
		for okKey, other := range st.clients {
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
	st.clients[k] = c.Clone()
	return nil
}

func (s *Store) DeleteClient(ctx context.Context, realmID, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	k := realmKey{realmID, id}
	if _, ok := st.clients[k]; !ok {
		return domain.ErrNotFound
	}
	delete(st.clients, k)
	return nil
}

func (s *Store) CreateOAuthAuthCode(ctx context.Context, code domainid.OAuthAuthCode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, exists := st.authCodes[code.CodeHash]; exists {
		return domain.ErrConflict
	}
	if code.CreatedAt.IsZero() {
		code.CreatedAt = time.Now().UTC()
	}
	st.authCodes[code.CodeHash] = code
	return nil
}

func (s *Store) ConsumeOAuthAuthCode(ctx context.Context, codeHash string, now time.Time) (domainid.OAuthAuthCode, error) {
	if err := ctx.Err(); err != nil {
		return domainid.OAuthAuthCode{}, err
	}
	st, unlock := s.writeLock()
	defer unlock()
	code, ok := st.authCodes[codeHash]
	if !ok {
		return domainid.OAuthAuthCode{}, domain.ErrNotFound
	}
	delete(st.authCodes, codeHash)
	if !now.Before(code.ExpiresAt) {
		return domainid.OAuthAuthCode{}, domain.ErrNotFound
	}
	return code, nil
}

func (s *Store) CreateOAuthAccessToken(ctx context.Context, tok domainid.OAuthAccessToken) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, exists := st.accessTokens[tok.TokenHash]; exists {
		return domain.ErrConflict
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	st.accessTokens[tok.TokenHash] = tok.Clone()
	return nil
}

func (s *Store) GetOAuthAccessToken(ctx context.Context, tokenHash string) (domainid.OAuthAccessToken, error) {
	if err := ctx.Err(); err != nil {
		return domainid.OAuthAccessToken{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	tok, ok := st.accessTokens[tokenHash]
	if !ok {
		return domainid.OAuthAccessToken{}, domain.ErrNotFound
	}
	return tok.Clone(), nil
}

func (s *Store) RevokeOAuthAccessToken(ctx context.Context, tokenHash string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	tok, ok := st.accessTokens[tokenHash]
	if !ok {
		return domain.ErrNotFound
	}
	now := time.Now().UTC()
	tok.RevokedAt = &now
	st.accessTokens[tokenHash] = tok
	return nil
}

func (s *Store) UpsertIdentityProvider(ctx context.Context, p domainid.IdentityProvider) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, ok := st.realms[p.RealmID]; !ok {
		return domain.ErrConflict
	}
	k := realmKey{p.RealmID, p.ID}
	now := time.Now().UTC()
	if existing, ok := st.idps[k]; ok {
		p.CreatedAt = existing.CreatedAt
	} else if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = now
	}
	st.idps[k] = p.Clone()
	return nil
}

func (s *Store) GetIdentityProvider(ctx context.Context, realmID, id string) (domainid.IdentityProvider, error) {
	if err := ctx.Err(); err != nil {
		return domainid.IdentityProvider{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	p, ok := st.idps[realmKey{realmID, id}]
	if !ok {
		return domainid.IdentityProvider{}, domain.ErrNotFound
	}
	return p.Clone(), nil
}

func (s *Store) ListIdentityProviders(ctx context.Context, realmID string) ([]domainid.IdentityProvider, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var out []domainid.IdentityProvider
	for _, p := range st.idps {
		if realmID == "" || p.RealmID == realmID {
			out = append(out, p.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) DeleteIdentityProvider(ctx context.Context, realmID, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	k := realmKey{realmID, id}
	if _, ok := st.idps[k]; !ok {
		return domain.ErrNotFound
	}
	delete(st.idps, k)
	return nil
}

func (s *Store) UpsertExternalIdentity(ctx context.Context, ext domainid.ExternalIdentity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if ext.CreatedAt.IsZero() {
		ext.CreatedAt = time.Now().UTC()
	}
	st.extIDs[extIDHash(ext.RealmID, ext.ProviderID, ext.Issuer, ext.Subject)] = ext
	return nil
}

func (s *Store) GetExternalIdentity(ctx context.Context, realmID, providerID, issuer, subject string) (domainid.ExternalIdentity, error) {
	if err := ctx.Err(); err != nil {
		return domainid.ExternalIdentity{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	ext, ok := st.extIDs[extIDHash(realmID, providerID, issuer, subject)]
	if !ok {
		return domainid.ExternalIdentity{}, domain.ErrNotFound
	}
	return ext, nil
}

func (s *Store) ListExternalIdentitiesByAccount(ctx context.Context, realmID, accountID string) ([]domainid.ExternalIdentity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var out []domainid.ExternalIdentity
	for _, ext := range st.extIDs {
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
	return out, nil
}

func (s *Store) DeleteExternalIdentity(ctx context.Context, realmID, accountID, providerID, issuer, subject string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	key := extIDHash(realmID, providerID, issuer, subject)
	ext, ok := st.extIDs[key]
	if !ok || ext.RealmID != realmID || ext.AccountID != accountID || ext.ProviderID != providerID || ext.Issuer != issuer || ext.Subject != subject {
		return domain.ErrNotFound
	}
	delete(st.extIDs, key)
	return nil
}
