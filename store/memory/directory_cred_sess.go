package memory

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
)

func (s *Store) CreateAccount(ctx context.Context, a domainid.Account) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, ok := st.realms[a.RealmID]; !ok {
		return domain.ErrConflict
	}
	if _, exists := st.accounts[a.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.accounts {
		if other.RealmID == a.RealmID {
			if strings.EqualFold(other.Email, a.Email) {
				return domain.ErrConflict
			}
			if a.Username != "" && strings.EqualFold(other.Username, a.Username) {
				return domain.ErrConflict
			}
		}
	}
	now := time.Now().UTC()
	if a.AdminState == "" {
		a.AdminState = domainid.AccountAdminEnabled
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	if a.UpdatedAt.IsZero() {
		a.UpdatedAt = now
	}
	st.accounts[a.ID] = a.Clone()
	return nil
}

func (s *Store) GetAccount(ctx context.Context, realmID, accountID string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	a, ok := st.accounts[accountID]
	if !ok || a.RealmID != realmID {
		return domainid.Account{}, domain.ErrNotFound
	}
	return a.Clone(), nil
}

func (s *Store) GetAccountByID(ctx context.Context, accountID string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	a, ok := st.accounts[accountID]
	if !ok {
		return domainid.Account{}, domain.ErrNotFound
	}
	return a.Clone(), nil
}

func (s *Store) GetAccountByEmail(ctx context.Context, realmID, email string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	for _, a := range st.accounts {
		if a.RealmID == realmID && strings.EqualFold(a.Email, email) {
			return a.Clone(), nil
		}
	}
	return domainid.Account{}, domain.ErrNotFound
}

func (s *Store) GetAccountByUsername(ctx context.Context, realmID, username string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	if username == "" {
		return domainid.Account{}, domain.ErrNotFound
	}
	st, unlock := s.readLock()
	defer unlock()
	for _, a := range st.accounts {
		if a.RealmID == realmID && strings.EqualFold(a.Username, username) {
			return a.Clone(), nil
		}
	}
	return domainid.Account{}, domain.ErrNotFound
}

func (s *Store) LockAccountForLogin(ctx context.Context, realmID, identifier string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	ident := strings.TrimSpace(identifier)
	st, unlock := s.readLock()
	defer unlock()
	for _, a := range st.accounts {
		if a.RealmID == realmID && (strings.EqualFold(a.Email, ident) || (a.Username != "" && strings.EqualFold(a.Username, ident))) {
			return a.Clone(), nil
		}
	}
	return domainid.Account{}, domain.ErrNotFound
}

func (s *Store) PageAccounts(ctx context.Context, f store.AccountFilter) (domain.Page[domainid.Account], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domainid.Account]{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var list []domainid.Account
	for _, a := range st.accounts {
		if f.RealmID != "" && a.RealmID != f.RealmID {
			continue
		}
		if f.AdminState != "" && string(a.EffectiveAdminState()) != f.AdminState {
			continue
		}
		if f.Kind != "" && string(a.Kind) != f.Kind {
			continue
		}
		if f.IDs != nil && !slices.Contains(f.IDs, a.ID) {
			continue
		}
		if len(f.ExcludeIDs) > 0 && slices.Contains(f.ExcludeIDs, a.ID) {
			continue
		}
		if f.EligibleAt != nil && !domainid.EvaluateAccountAvailability(a, *f.EligibleAt).Available {
			continue
		}
		if f.Search != "" {
			hit := containsFold(a.DisplayName, f.Search) || containsFold(a.Username, f.Search) || containsFold(a.ID, f.Search)
			if !f.DisplayOnly {
				hit = hit || containsFold(a.Email, f.Search)
			}
			if !hit {
				continue
			}
		}
		list = append(list, a.Clone())
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	items, total := slicePage(list, f.Limit, f.Offset)
	p := domain.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = f.Offset
	return p, nil
}

func (s *Store) UpdateAccount(ctx context.Context, a domainid.Account) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	existing, ok := st.accounts[a.ID]
	if !ok || existing.RealmID != a.RealmID {
		return domain.ErrNotFound
	}
	for id, other := range st.accounts {
		if id == a.ID || other.RealmID != a.RealmID {
			continue
		}
		if strings.EqualFold(other.Email, a.Email) {
			return domain.ErrConflict
		}
		if a.Username != "" && strings.EqualFold(other.Username, a.Username) {
			return domain.ErrConflict
		}
	}
	a.CreatedAt = existing.CreatedAt
	if a.UpdatedAt.IsZero() {
		a.UpdatedAt = time.Now().UTC()
	}
	st.accounts[a.ID] = a.Clone()
	return nil
}

func (s *Store) SetAccountLastLogin(ctx context.Context, realmID, accountID string, at time.Time, ip, method string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	a, ok := st.accounts[accountID]
	if !ok || a.RealmID != realmID {
		return domain.ErrNotFound
	}
	ts := at.UTC()
	a.LastLoginAt = &ts
	a.LastLoginIP = ip
	a.LastLoginMethod = method
	a.UpdatedAt = ts
	st.accounts[accountID] = a
	return nil
}

func (s *Store) SetAccountLoginAttempts(ctx context.Context, realmID, accountID string, failures int, failedAt, lockUntil *time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	a, ok := st.accounts[accountID]
	if !ok || a.RealmID != realmID {
		return domain.ErrNotFound
	}
	a.FailedLoginAttempts = failures
	a.LastLoginFailureAt = cloneTime(failedAt)
	a.LockedUntil = cloneTime(lockUntil)
	st.accounts[accountID] = a
	return nil
}

func (s *Store) DeleteAccount(ctx context.Context, realmID, accountID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	a, ok := st.accounts[accountID]
	if !ok || a.RealmID != realmID {
		return domain.ErrNotFound
	}
	delete(st.accounts, accountID)
	maps.DeleteFunc(st.groupMembers, func(k memberKey, _ struct{}) bool { return k.accountID == accountID })
	maps.DeleteFunc(st.credentials, func(_ string, v domainid.Credential) bool { return v.RealmID == realmID && v.AccountID == accountID })
	maps.DeleteFunc(st.sessions, func(_ string, v domainid.Session) bool { return v.RealmID == realmID && v.AccountID == accountID })
	maps.DeleteFunc(st.passwordResets, func(_ string, v domainid.PasswordReset) bool { return v.RealmID == realmID && v.AccountID == accountID })
	maps.DeleteFunc(st.authCodes, func(_ string, v domainid.OAuthAuthCode) bool { return v.RealmID == realmID && v.AccountID == accountID })
	maps.DeleteFunc(st.accessTokens, func(_ string, v domainid.OAuthAccessToken) bool {
		return v.RealmID == realmID && v.AccountID == accountID
	})
	maps.DeleteFunc(st.extIDs, func(_ string, v domainid.ExternalIdentity) bool {
		return v.RealmID == realmID && v.AccountID == accountID
	})
	maps.DeleteFunc(st.invitations, func(_ string, v domainid.Invitation) bool { return v.RealmID == realmID && v.AccountID == accountID })
	maps.DeleteFunc(st.bindings, func(_ string, v authz.PolicyBinding) bool {
		return v.RealmID == realmID && v.SubjectType == authz.SubjectTypeAccount && v.SubjectID == accountID
	})
	maps.DeleteFunc(st.grants, func(_ string, v authz.ResourceGrant) bool {
		return v.RealmID == realmID && v.SubjectType == authz.SubjectTypeAccount && v.SubjectID == accountID
	})
	s.markDirty()
	return nil
}

func (s *Store) PutPasswordReset(ctx context.Context, reset domainid.PasswordReset) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if reset.CreatedAt.IsZero() {
		reset.CreatedAt = time.Now().UTC()
	}
	st.passwordResets[reset.TokenHash] = reset
	return nil
}

func (s *Store) ConsumePasswordReset(ctx context.Context, realmID, tokenHash string, now time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	st, unlock := s.writeLock()
	defer unlock()
	r, ok := st.passwordResets[tokenHash]
	if !ok || r.RealmID != realmID {
		return "", domain.ErrNotFound
	}
	delete(st.passwordResets, tokenHash)
	if !now.Before(r.ExpiresAt) {
		return "", domain.ErrNotFound
	}
	return r.AccountID, nil
}

func (s *Store) DeletePasswordResets(ctx context.Context, realmID, accountID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	for k, r := range st.passwordResets {
		if r.RealmID == realmID && r.AccountID == accountID {
			delete(st.passwordResets, k)
		}
	}
	return nil
}

func (s *Store) CreateGroup(ctx context.Context, g domainid.Group) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, exists := st.groups[g.ID]; exists {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	if g.UpdatedAt.IsZero() {
		g.UpdatedAt = now
	}
	st.setGroup(g)
	s.markDirty()
	return nil
}

func (st *state) setGroup(g domainid.Group) {
	if g.MemberIDs != nil {
		maps.DeleteFunc(st.groupMembers, func(k memberKey, _ struct{}) bool { return k.groupID == g.ID })
		for _, mid := range g.MemberIDs {
			st.groupMembers[memberKey{g.ID, mid}] = struct{}{}
		}
		g.MemberIDs = nil
	}
	st.groups[g.ID] = g
}

func populateGroupMembers(st *state, g *domainid.Group) {
	var mids []string
	for mk := range st.groupMembers {
		if mk.groupID == g.ID {
			mids = append(mids, mk.accountID)
		}
	}
	sort.Strings(mids)
	g.MemberIDs = mids
}

func (s *Store) GetGroup(ctx context.Context, realmID, groupID string) (domainid.Group, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Group{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	g, ok := st.groups[groupID]
	if !ok || g.RealmID != realmID {
		return domainid.Group{}, domain.ErrNotFound
	}
	cp := g.Clone()
	populateGroupMembers(st, &cp)
	return cp, nil
}

func (s *Store) ListGroups(ctx context.Context, f store.GroupFilter) ([]domainid.Group, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var out []domainid.Group
	for _, g := range st.groups {
		if f.RealmID != "" && g.RealmID != f.RealmID {
			continue
		}
		if f.ScopeID != "" && g.ScopeID != f.ScopeID {
			continue
		}
		if f.Search != "" && !containsFold(g.Name, f.Search) {
			continue
		}
		cp := g.Clone()
		populateGroupMembers(st, &cp)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) UpdateGroup(ctx context.Context, g domainid.Group) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	existing, ok := st.groups[g.ID]
	if !ok || existing.RealmID != g.RealmID {
		return domain.ErrNotFound
	}
	g.CreatedAt = existing.CreatedAt
	if g.UpdatedAt.IsZero() {
		g.UpdatedAt = time.Now().UTC()
	}
	st.setGroup(g)
	s.markDirty()
	return nil
}

func (s *Store) DeleteGroup(ctx context.Context, realmID, groupID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	g, ok := st.groups[groupID]
	if !ok || g.RealmID != realmID {
		return domain.ErrNotFound
	}
	for _, other := range st.groups {
		if other.RealmID == realmID && other.ParentID == groupID {
			return store.ErrGroupHasChildren
		}
	}
	for _, b := range st.bindings {
		if b.RealmID == realmID && b.SubjectType == "group" && b.SubjectID == groupID {
			return store.ErrGroupHasBindings
		}
	}
	for _, gr := range st.grants {
		if gr.RealmID == realmID && gr.SubjectType == "group" && gr.SubjectID == groupID {
			return store.ErrGroupHasGrants
		}
	}
	delete(st.groups, groupID)
	s.markDirty()
	for mk := range st.groupMembers {
		if mk.groupID == groupID {
			delete(st.groupMembers, mk)
		}
	}
	return nil
}

func (s *Store) AddGroupMember(ctx context.Context, realmID, groupID, accountID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	g, ok := st.groups[groupID]
	if !ok || g.RealmID != realmID {
		return domain.ErrNotFound
	}
	st.groupMembers[memberKey{groupID, accountID}] = struct{}{}
	s.markDirty()
	return nil
}

func (s *Store) RemoveGroupMember(ctx context.Context, realmID, groupID, accountID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	g, ok := st.groups[groupID]
	if !ok || g.RealmID != realmID {
		return domain.ErrNotFound
	}
	delete(st.groupMembers, memberKey{groupID, accountID})
	s.markDirty()
	return nil
}

func (s *Store) ListGroupMemberIDs(ctx context.Context, realmID, groupID string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	g, ok := st.groups[groupID]
	if !ok || g.RealmID != realmID {
		return nil, domain.ErrNotFound
	}
	var out []string
	for mk := range st.groupMembers {
		if mk.groupID == groupID {
			out = append(out, mk.accountID)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (s *Store) CreateCredential(ctx context.Context, c domainid.Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, exists := st.credentials[c.ID]; exists {
		return domain.ErrConflict
	}
	if isTokenCredType(c.Type) && c.SecretHash != "" {
		for _, other := range st.credentials {
			if other.Type == c.Type && other.SecretHash == c.SecretHash {
				return domain.ErrConflict
			}
		}
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	st.credentials[c.ID] = c.Clone()
	return nil
}

func (s *Store) UpsertCredential(ctx context.Context, c domainid.Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if existing, ok := st.credentials[c.ID]; ok {
		c.CreatedAt = existing.CreatedAt
	} else if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	st.credentials[c.ID] = c.Clone()
	return nil
}

func (s *Store) GetCredential(ctx context.Context, realmID, id string) (domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Credential{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	c, ok := st.credentials[id]
	if !ok || c.RealmID != realmID {
		return domainid.Credential{}, domain.ErrNotFound
	}
	return c.Clone(), nil
}

func (s *Store) GetCredentialBySecretHash(ctx context.Context, credType, secretHash string) (domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Credential{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	for _, c := range st.credentials {
		if c.Type == credType && c.SecretHash == secretHash {
			return c.Clone(), nil
		}
	}
	return domainid.Credential{}, domain.ErrNotFound
}

func (s *Store) ListCredentials(ctx context.Context, realmID, accountID, credType string) ([]domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var out []domainid.Credential
	for _, c := range st.credentials {
		if c.RealmID != realmID {
			continue
		}
		if accountID != "" && c.AccountID != accountID {
			continue
		}
		if credType != "" && c.Type != credType {
			continue
		}
		out = append(out, c.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) UpdateCredential(ctx context.Context, c domainid.Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	existing, ok := st.credentials[c.ID]
	if !ok || existing.RealmID != c.RealmID {
		return domain.ErrNotFound
	}
	c.CreatedAt = existing.CreatedAt
	st.credentials[c.ID] = c.Clone()
	return nil
}

func (s *Store) TouchCredentialUsage(ctx context.Context, id string, at, cutoff time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	c, ok := st.credentials[id]
	if !ok || c.RevokedAt != nil || (c.ExpiresAt != nil && !at.Before(*c.ExpiresAt)) {
		return nil
	}
	if c.LastUsedAt == nil || c.LastUsedAt.Before(cutoff) {
		ts := at.UTC()
		c.LastUsedAt = &ts
		st.credentials[id] = c
	}
	return nil
}

func (s *Store) RevokeCredential(ctx context.Context, realmID, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	c, ok := st.credentials[id]
	if !ok || c.RealmID != realmID {
		return domain.ErrNotFound
	}
	now := time.Now().UTC()
	c.RevokedAt = &now
	st.credentials[id] = c
	return nil
}

func (s *Store) DeleteCredential(ctx context.Context, realmID, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	c, ok := st.credentials[id]
	if !ok || c.RealmID != realmID {
		return domain.ErrNotFound
	}
	delete(st.credentials, id)
	return nil
}

func (s *Store) CreateSession(ctx context.Context, sess domainid.Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, exists := st.sessions[sess.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.sessions {
		if other.TokenHash == sess.TokenHash {
			return domain.ErrConflict
		}
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = time.Now().UTC()
	}
	st.sessions[sess.ID] = sess.Clone()
	return nil
}

func (s *Store) GetSession(ctx context.Context, realmID, id string) (domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Session{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	sess, ok := st.sessions[id]
	if !ok || sess.RealmID != realmID {
		return domainid.Session{}, domain.ErrNotFound
	}
	return sess.Clone(), nil
}

func (s *Store) GetSessionByTokenHash(ctx context.Context, tokenHash string) (domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Session{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	for _, sess := range st.sessions {
		if sess.TokenHash == tokenHash {
			return sess.Clone(), nil
		}
	}
	return domainid.Session{}, domain.ErrNotFound
}

func (s *Store) ListAccountSessions(ctx context.Context, realmID, accountID string) ([]domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var out []domainid.Session
	for _, sess := range st.sessions {
		if sess.RealmID == realmID && sess.AccountID == accountID {
			out = append(out, sess.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *Store) TouchSession(ctx context.Context, id string, at, cutoff time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	sess, ok := st.sessions[id]
	if !ok || sess.RevokedAt != nil || !at.Before(sess.ExpiresAt) {
		return nil
	}
	if sess.LastSeenAt == nil || sess.LastSeenAt.Before(cutoff) {
		ts := at.UTC()
		sess.LastSeenAt = &ts
		st.sessions[id] = sess
	}
	return nil
}

func (s *Store) RevokeSession(ctx context.Context, realmID, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	sess, ok := st.sessions[id]
	if !ok || sess.RealmID != realmID {
		return domain.ErrNotFound
	}
	now := time.Now().UTC()
	sess.RevokedAt = &now
	st.sessions[id] = sess
	return nil
}

func (s *Store) RevokeAllAccountSessions(ctx context.Context, realmID, accountID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	now := time.Now().UTC()
	for id, sess := range st.sessions {
		if sess.RealmID == realmID && sess.AccountID == accountID && sess.RevokedAt == nil {
			sess.RevokedAt = &now
			st.sessions[id] = sess
		}
	}
	return nil
}

func (s *Store) PruneExpiredSessions(ctx context.Context, before time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	for id, sess := range st.sessions {
		if sess.ExpiresAt.Before(before) {
			delete(st.sessions, id)
		}
	}
	return nil
}

func (s *Store) RevokeAccountAuthTokens(ctx context.Context, realmID, accountID string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	st, unlock := s.writeLock()
	defer unlock()
	now := time.Now().UTC()
	var n int64
	for k, r := range st.passwordResets {
		if r.RealmID == realmID && r.AccountID == accountID {
			delete(st.passwordResets, k)
			n++
		}
	}
	for k, c := range st.authCodes {
		if c.RealmID == realmID && c.AccountID == accountID {
			delete(st.authCodes, k)
			n++
		}
	}
	for k, t := range st.accessTokens {
		if t.RealmID == realmID && t.AccountID == accountID && t.RevokedAt == nil {
			t.RevokedAt = &now
			st.accessTokens[k] = t
			n++
		}
	}
	return n, nil
}

func (s *Store) PruneExpiredAuthTokens(ctx context.Context, before time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	st, unlock := s.writeLock()
	defer unlock()
	var n int64
	for k, r := range st.passwordResets {
		if r.ExpiresAt.Before(before) {
			delete(st.passwordResets, k)
			n++
		}
	}
	for k, c := range st.authCodes {
		if c.ExpiresAt.Before(before) {
			delete(st.authCodes, k)
			n++
		}
	}
	for k, t := range st.accessTokens {
		if t.ExpiresAt.Before(before) {
			delete(st.accessTokens, k)
			n++
		}
	}
	return n, nil
}

func (s *Store) CreateInvitation(ctx context.Context, inv domainid.Invitation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, exists := st.invitations[inv.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.invitations {
		if other.TokenHash == inv.TokenHash {
			return domain.ErrConflict
		}
	}
	st.invitations[inv.ID] = inv.Clone()
	return nil
}

func (s *Store) GetInvitation(ctx context.Context, realmID, id string) (domainid.Invitation, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Invitation{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	inv, ok := st.invitations[id]
	if !ok || inv.RealmID != realmID {
		return domainid.Invitation{}, domain.ErrNotFound
	}
	return inv.Clone(), nil
}

func (s *Store) GetInvitationByTokenHash(ctx context.Context, tokenHash string) (domainid.Invitation, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Invitation{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	for _, inv := range st.invitations {
		if inv.TokenHash == tokenHash {
			return inv.Clone(), nil
		}
	}
	return domainid.Invitation{}, domain.ErrNotFound
}

func (s *Store) PageInvitations(ctx context.Context, f store.InvitationFilter, now time.Time) (domain.Page[domainid.Invitation], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domainid.Invitation]{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var list []domainid.Invitation
	for _, inv := range st.invitations {
		if f.RealmID != "" && inv.RealmID != f.RealmID {
			continue
		}
		if f.ScopeID != "" && inv.ScopeID != f.ScopeID {
			continue
		}
		if f.AccountID != "" && inv.AccountID != f.AccountID {
			continue
		}
		if f.Status != "" && inv.StatusAt(now) != f.Status {
			continue
		}
		list = append(list, inv.Clone())
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	items, total := slicePage(list, f.Limit, f.Offset)
	p := domain.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = f.Offset
	return p, nil
}

func (st *state) pendingInvitation(inv domainid.Invitation, now time.Time) (domainid.Invitation, error) {
	cur, ok := st.invitations[inv.ID]
	if !ok || cur.RealmID != inv.RealmID {
		return domainid.Invitation{}, domain.ErrNotFound
	}
	if cur.StatusAt(now) != domainid.InvitationPending || cur.RevokedAt != nil || cur.TokenHash != inv.TokenHash ||
		cur.UsedCount != inv.UsedCount || cur.MaxUses != inv.MaxUses || cur.UsedCount >= cur.MaxUses {
		return domainid.Invitation{}, domain.ErrConflict
	}
	return cur, nil
}

func (s *Store) ConsumeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	cur, err := st.pendingInvitation(inv, now)
	if err != nil {
		return err
	}
	cur.UsedCount++
	if cur.UsedCount >= cur.MaxUses {
		cur.Status = domainid.InvitationAccepted
	}
	st.invitations[inv.ID] = cur
	return nil
}

func (s *Store) RevokeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	cur, err := st.pendingInvitation(inv, now)
	if err != nil {
		return err
	}
	ts := now.UTC()
	cur.Status = domainid.InvitationRevoked
	cur.RevokedAt = &ts
	st.invitations[inv.ID] = cur
	return nil
}

func (s *Store) RevokePendingAccountInvitations(ctx context.Context, realmID, accountID, email string, now time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	st, unlock := s.writeLock()
	defer unlock()
	ts := now.UTC()
	var n int64
	for id, inv := range st.invitations {
		if inv.RealmID != realmID || inv.Status != domainid.InvitationPending {
			continue
		}
		if (accountID != "" && inv.AccountID == accountID) || (email != "" && strings.EqualFold(inv.Email, email)) {
			inv.Status = domainid.InvitationRevoked
			inv.RevokedAt = &ts
			st.invitations[id] = inv
			n++
		}
	}
	return n, nil
}

func (s *Store) PruneExpiredInvitations(ctx context.Context, before time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	st, unlock := s.writeLock()
	defer unlock()
	var n int64
	for id, inv := range st.invitations {
		if inv.ExpiresAt.Before(before) {
			delete(st.invitations, id)
			n++
		}
	}
	return n, nil
}

func isTokenCredType(t string) bool {
	return t == domainid.CredentialTypePAT || t == domainid.CredentialTypeServiceKey
}

func cloneTime(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
