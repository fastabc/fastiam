package memstate

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
)

func (st *State) CreateAccount(a domainid.Account) error {
	if _, ok := st.Realms[a.RealmID]; !ok {
		return domain.ErrConflict
	}
	if _, exists := st.Accounts[a.ID]; exists {
		return domain.ErrConflict
	}
	a.Email = strings.ToLower(strings.TrimSpace(a.Email))
	a.Username = strings.ToLower(strings.TrimSpace(a.Username))
	for _, other := range st.Accounts {
		if other.RealmID == a.RealmID {
			if strings.EqualFold(other.Email, a.Email) {
				return domain.ErrConflict
			}
			if a.Username != "" && strings.EqualFold(other.Username, a.Username) {
				return domain.ErrConflict
			}
		}
	}
	if a.Kind == "" {
		a.Kind = domainid.AccountKindHuman
	}
	a.AdminState = a.EffectiveAdminState()
	now := time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	if a.UpdatedAt.IsZero() {
		a.UpdatedAt = now
	}
	st.cowAccounts()
	st.Accounts[a.ID] = a.Clone()
	st.emit("accounts", a.ID, false)
	return nil
}

func (st *State) GetAccount(realmID, accountID string) (domainid.Account, error) {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(accountID) == "" {
		return domainid.Account{}, domain.ErrNotFound
	}
	a, ok := st.Accounts[accountID]
	if !ok || a.RealmID != realmID {
		return domainid.Account{}, domain.ErrNotFound
	}
	return a.Clone(), nil
}

func (st *State) GetAccountByID(accountID string) (domainid.Account, error) {
	if strings.TrimSpace(accountID) == "" {
		return domainid.Account{}, domain.ErrNotFound
	}
	a, ok := st.Accounts[accountID]
	if !ok {
		return domainid.Account{}, domain.ErrNotFound
	}
	return a.Clone(), nil
}

func (st *State) GetAccountByEmail(realmID, email string) (domainid.Account, error) {
	norm := strings.ToLower(strings.TrimSpace(email))
	if strings.TrimSpace(realmID) == "" || norm == "" {
		return domainid.Account{}, domain.ErrNotFound
	}
	for _, a := range st.Accounts {
		if a.RealmID == realmID && strings.EqualFold(a.Email, norm) {
			return a.Clone(), nil
		}
	}
	return domainid.Account{}, domain.ErrNotFound
}

func (st *State) GetAccountByUsername(realmID, username string) (domainid.Account, error) {
	norm := strings.ToLower(strings.TrimSpace(username))
	if strings.TrimSpace(realmID) == "" || norm == "" {
		return domainid.Account{}, domain.ErrNotFound
	}
	for _, a := range st.Accounts {
		if a.RealmID == realmID && strings.EqualFold(a.Username, norm) {
			return a.Clone(), nil
		}
	}
	return domainid.Account{}, domain.ErrNotFound
}

func (st *State) LockAccountForLogin(realmID, identifier string) (domainid.Account, error) {
	ident := strings.ToLower(strings.TrimSpace(identifier))
	if strings.TrimSpace(realmID) == "" || ident == "" {
		return domainid.Account{}, domain.ErrNotFound
	}
	for _, a := range st.Accounts {
		if a.RealmID == realmID && (strings.EqualFold(a.Email, ident) || (a.Username != "" && strings.EqualFold(a.Username, ident))) {
			return a.Clone(), nil
		}
	}
	return domainid.Account{}, domain.ErrNotFound
}

func (st *State) PageAccounts(f store.AccountFilter) pagex.Page[domainid.Account] {
	var list []domainid.Account
	for _, a := range st.Accounts {
		if f.RealmID != "" && a.RealmID != f.RealmID {
			continue
		}
		if f.AdminState != "" && a.EffectiveAdminState() != f.AdminState {
			continue
		}
		if f.Kind != "" && a.Kind != f.Kind {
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
		if search := strings.TrimSpace(f.Search); search != "" {
			hit := containsFold(a.DisplayName, search) || containsFold(a.Username, search) || containsFold(a.ID, search)
			if !f.DisplayOnly {
				hit = hit || containsFold(a.Email, search)
			}
			if !hit {
				continue
			}
		}
		list = append(list, a.Clone())
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	items, total := SlicePage(list, f.Limit, f.Offset)
	p := pagex.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = max(0, f.Offset)
	return p
}

func (st *State) UpdateAccount(a domainid.Account) error {
	if strings.TrimSpace(a.RealmID) == "" || strings.TrimSpace(a.ID) == "" {
		return domain.ErrNotFound
	}
	existing, ok := st.Accounts[a.ID]
	if !ok || existing.RealmID != a.RealmID {
		return domain.ErrNotFound
	}
	a.Email = strings.ToLower(strings.TrimSpace(a.Email))
	a.Username = strings.ToLower(strings.TrimSpace(a.Username))
	a.AdminState = a.EffectiveAdminState()
	for id, other := range st.Accounts {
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
	st.cowAccounts()
	st.Accounts[a.ID] = a.Clone()
	st.emit("accounts", a.ID, false)
	return nil
}

func (st *State) SetAccountLastLogin(realmID, accountID string, at time.Time, ip, method string) error {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(accountID) == "" {
		return domain.ErrNotFound
	}
	a, ok := st.Accounts[accountID]
	if !ok || a.RealmID != realmID {
		return domain.ErrNotFound
	}
	ts := at.UTC()
	a.LastLoginAt = &ts
	a.LastLoginIP = ip
	a.LastLoginMethod = method
	a.FailedLoginAttempts = 0
	a.LastLoginFailureAt = nil
	a.LockedUntil = nil
	a.UpdatedAt = ts
	st.cowAccounts()
	st.Accounts[accountID] = a
	st.emit("accounts", accountID, false)
	return nil
}

func (st *State) SetAccountLoginAttempts(realmID, accountID string, failures int, failedAt, lockUntil *time.Time) error {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(accountID) == "" {
		return domain.ErrNotFound
	}
	a, ok := st.Accounts[accountID]
	if !ok || a.RealmID != realmID {
		return domain.ErrNotFound
	}
	a.FailedLoginAttempts = failures
	a.LastLoginFailureAt = cloneTime(failedAt)
	a.LockedUntil = cloneTime(lockUntil)
	a.UpdatedAt = time.Now().UTC()
	st.cowAccounts()
	st.Accounts[accountID] = a
	st.emit("accounts", accountID, false)
	return nil
}

func (st *State) DeleteAccount(realmID, accountID string) error {
	a, ok := st.Accounts[accountID]
	if !ok || a.RealmID != realmID {
		return domain.ErrNotFound
	}
	st.cowAccounts()
	delete(st.Accounts, accountID)
	st.emit("accounts", accountID, true)

	for mk := range st.GroupMembers {
		if mk.AccountID == accountID {
			st.cowGroupMembers()
			delete(st.GroupMembers, mk)
			st.emit("group_members", mk.GroupID+"/"+mk.AccountID, true)
		}
	}
	for id, v := range st.Credentials {
		if v.RealmID == realmID && v.AccountID == accountID {
			st.cowCredentials()
			delete(st.Credentials, id)
			st.emit("credentials", id, true)
			if isTokenCredType(v.Type) && v.SecretHash != "" {
				st.emit("idx/cred_hash", string(v.Type)+"/"+v.SecretHash, true)
			}
		}
	}
	for id, v := range st.Sessions {
		if v.RealmID == realmID && v.AccountID == accountID {
			st.cowSessions()
			delete(st.Sessions, id)
			st.emit("sessions", id, true)
			if v.TokenHash != "" {
				st.emit("idx/session_token", v.TokenHash, true)
			}
		}
	}
	for h, v := range st.PasswordResets {
		if v.RealmID == realmID && v.AccountID == accountID {
			st.cowPasswordResets()
			delete(st.PasswordResets, h)
			st.emit("password_resets", h, true)
		}
	}
	for h, v := range st.AuthCodes {
		if v.RealmID == realmID && v.AccountID == accountID {
			st.cowAuthCodes()
			delete(st.AuthCodes, h)
			st.emit("auth_codes", h, true)
		}
	}
	for h, v := range st.AccessTokens {
		if v.RealmID == realmID && v.AccountID == accountID {
			st.cowAccessTokens()
			delete(st.AccessTokens, h)
			st.emit("access_tokens", h, true)
		}
	}
	for h, v := range st.ExtIDs {
		if v.RealmID == realmID && v.AccountID == accountID {
			st.cowExtIDs()
			delete(st.ExtIDs, h)
			st.emit("ext_ids", h, true)
		}
	}
	for id, v := range st.Invitations {
		if v.RealmID == realmID && v.AccountID == accountID {
			st.cowInvitations()
			delete(st.Invitations, id)
			st.emit("invitations", id, true)
		}
	}
	for id, v := range st.Bindings {
		if v.RealmID == realmID && v.SubjectType == authz.SubjectTypeAccount && v.SubjectID == accountID {
			st.cowBindings()
			delete(st.Bindings, id)
			st.emit("bindings", id, true)
		}
	}
	for id, v := range st.Grants {
		if v.RealmID == realmID && v.SubjectType == authz.SubjectTypeAccount && v.SubjectID == accountID {
			st.cowGrants()
			delete(st.Grants, id)
			st.emit("grants", id, true)
		}
	}
	return nil
}

func (st *State) CreateGroup(g domainid.Group) error {
	if _, exists := st.Groups[g.ID]; exists {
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
	return nil
}

func (st *State) setGroup(g domainid.Group) {
	if g.MemberIDs != nil {
		st.cowGroupMembers()
		for mk := range st.GroupMembers {
			if mk.GroupID == g.ID {
				delete(st.GroupMembers, mk)
				st.emit("group_members", mk.GroupID+"/"+mk.AccountID, true)
			}
		}
		for _, mid := range g.MemberIDs {
			mk := MemberKey{g.ID, mid}
			st.GroupMembers[mk] = struct{}{}
			st.emit("group_members", mk.GroupID+"/"+mk.AccountID, false)
		}
		g.MemberIDs = nil
	}
	st.cowGroups()
	st.Groups[g.ID] = g.Clone()
	st.emit("groups", g.ID, false)
}

func (st *State) populateGroupMembers(g *domainid.Group) {
	var mids []string
	for mk := range st.GroupMembers {
		if mk.GroupID == g.ID {
			mids = append(mids, mk.AccountID)
		}
	}
	sort.Strings(mids)
	g.MemberIDs = mids
}

func (st *State) GetGroup(realmID, groupID string) (domainid.Group, error) {
	g, ok := st.Groups[groupID]
	if !ok || g.RealmID != realmID {
		return domainid.Group{}, domain.ErrNotFound
	}
	cp := g.Clone()
	st.populateGroupMembers(&cp)
	return cp, nil
}

func (st *State) ListGroups(f store.GroupFilter) []domainid.Group {
	var out []domainid.Group
	for _, g := range st.Groups {
		if f.RealmID != "" && g.RealmID != f.RealmID {
			continue
		}
		if f.ScopeID != "" && g.ScopeID != f.ScopeID {
			continue
		}
		if search := strings.TrimSpace(f.Search); search != "" && !(containsFold(g.Name, search) || containsFold(g.Description, search) || containsFold(g.ID, search)) {
			continue
		}
		cp := g.Clone()
		st.populateGroupMembers(&cp)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (st *State) UpdateGroup(g domainid.Group) error {
	existing, ok := st.Groups[g.ID]
	if !ok || existing.RealmID != g.RealmID {
		return domain.ErrNotFound
	}
	g.CreatedAt = existing.CreatedAt
	if g.UpdatedAt.IsZero() {
		g.UpdatedAt = time.Now().UTC()
	}
	st.setGroup(g)
	return nil
}

func (st *State) DeleteGroup(realmID, groupID string) error {
	g, ok := st.Groups[groupID]
	if !ok || g.RealmID != realmID {
		return domain.ErrNotFound
	}
	for _, other := range st.Groups {
		if other.RealmID == realmID && other.ParentID == groupID {
			return store.ErrGroupHasChildren
		}
	}
	for _, b := range st.Bindings {
		if b.RealmID == realmID && b.SubjectType == authz.SubjectTypeGroup && b.SubjectID == groupID {
			return store.ErrGroupHasBindings
		}
	}
	for _, gr := range st.Grants {
		if gr.RealmID == realmID && gr.SubjectType == authz.SubjectTypeGroup && gr.SubjectID == groupID {
			return store.ErrGroupHasGrants
		}
	}
	st.cowGroups()
	delete(st.Groups, groupID)
	st.emit("groups", groupID, true)
	for mk := range st.GroupMembers {
		if mk.GroupID == groupID {
			st.cowGroupMembers()
			delete(st.GroupMembers, mk)
			st.emit("group_members", mk.GroupID+"/"+mk.AccountID, true)
		}
	}
	return nil
}

func (st *State) AddGroupMember(realmID, groupID, accountID string) error {
	g, ok := st.Groups[groupID]
	if !ok || g.RealmID != realmID {
		return domain.ErrNotFound
	}
	mk := MemberKey{groupID, accountID}
	st.cowGroupMembers()
	st.GroupMembers[mk] = struct{}{}
	st.emit("group_members", mk.GroupID+"/"+mk.AccountID, false)
	return nil
}

func (st *State) RemoveGroupMember(realmID, groupID, accountID string) error {
	g, ok := st.Groups[groupID]
	if !ok || g.RealmID != realmID {
		return domain.ErrNotFound
	}
	mk := MemberKey{groupID, accountID}
	if _, exists := st.GroupMembers[mk]; !exists {
		return domain.ErrNotFound
	}
	st.cowGroupMembers()
	delete(st.GroupMembers, mk)
	st.emit("group_members", mk.GroupID+"/"+mk.AccountID, true)
	return nil
}

func (st *State) ListGroupMemberIDs(realmID, groupID string) ([]string, error) {
	g, ok := st.Groups[groupID]
	if !ok || g.RealmID != realmID {
		return nil, domain.ErrNotFound
	}
	var out []string
	for mk := range st.GroupMembers {
		if mk.GroupID == groupID {
			out = append(out, mk.AccountID)
		}
	}
	sort.Strings(out)
	return out, nil
}
