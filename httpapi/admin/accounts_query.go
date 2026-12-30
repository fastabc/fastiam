package admin

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
)

type accountGroupRef struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	ScopeID   string `json:"scope_id"`
	ScopeName string `json:"scope_name,omitempty"`
}

type accountDetailView struct {
	accountView
	AvatarURL           string            `json:"avatar_url,omitempty"`
	LastLoginIP         string            `json:"last_login_ip,omitempty"`
	LastLoginMethod     string            `json:"last_login_method,omitempty"`
	ActiveSessionsCount int               `json:"active_sessions_count"`
	Groups              []accountGroupRef `json:"groups"`
}

func matchesAccountStatusFilter(filter string, v accountView) bool {
	switch strings.ToLower(strings.TrimSpace(filter)) {
	case "":
		return true
	case "active", "enabled":
		return v.Status == id.AccountEffectiveActive
	case "disabled":
		return v.Status == id.AccountEffectiveDisabled
	case "locked":
		return v.Status == id.AccountEffectiveTempLocked || v.Status == id.AccountEffectiveLockedPermanent
	case "locked_temporary", "temporarily_locked":
		return v.Status == id.AccountEffectiveTempLocked
	case "locked_permanent":
		return v.Status == id.AccountEffectiveLockedPermanent
	case "expired":
		return v.Status == id.AccountEffectiveExpired
	default:
		return false
	}
}

func (c *request) listAccounts() (any, error) {
	q := c.query
	f := store.AccountFilter{
		RealmID: c.realm.ID, Limit: c.page.Limit, Offset: c.page.Offset, Search: q.Get("q"),
		AdminState: id.AdminState(q.Get("admin_state")), Kind: id.AccountKind(q.Get("kind")),
	}
	if f.AdminState != "" && !f.AdminState.Valid() {
		return nil, invalidField("admin_state", "invalid admin_state")
	}
	if f.Kind != "" && !f.Kind.Valid() {
		return nil, invalidField("kind", "invalid account kind")
	}
	statusFilter := strings.TrimSpace(q.Get("effective_status"))
	if statusFilter == "" {
		statusFilter = strings.TrimSpace(q.Get("status"))
	}
	if statusFilter != "" && !slices.Contains([]string{"active", "enabled", "disabled", "locked", "locked_temporary", "locked_permanent", "expired"}, strings.ToLower(statusFilter)) {
		return nil, invalidField("status", "invalid status filter")
	}
	mfaFilter, err := parseBoolParam(q, "mfa_enabled")
	if err != nil {
		return nil, err
	}
	groupID := strings.TrimSpace(q.Get("group_id"))
	roleID := strings.TrimSpace(q.Get("role_id"))
	hasSort := q.Get("sort") != "" || q.Get("sort_by") != "" || q.Get("sort_dir") != ""
	sortBy, sortDir, err := parseSort(q, "created_at", "desc", "created_at", "email", "display_name", "last_login_at")
	if err != nil {
		return nil, err
	}

	if statusFilter == "" && mfaFilter == nil && groupID == "" && roleID == "" && !hasSort {
		p, err := c.tx.PageAccounts(c.ctx, f)
		if err != nil {
			return nil, err
		}
		out := pagex.Page[accountView]{Total: p.Total, Limit: f.Limit, Offset: f.Offset, Items: make([]accountView, 0, len(p.Items))}
		for _, a := range p.Items {
			u, err := c.accountView(a)
			if err != nil {
				return nil, err
			}
			out.Items = append(out.Items, u)
		}
		out.NextCursor = c.setNextCursor(out.Total, out.Offset, len(out.Items))
		return out, nil
	}

	var allowedIDs map[string]bool
	if groupID != "" {
		members, err := c.tx.ListGroupMemberIDs(c.ctx, c.realm.ID, groupID)
		if errors.Is(err, domain.ErrNotFound) {
			return slicePage[accountView](c, nil), nil
		}
		if err != nil {
			return nil, err
		}
		allowedIDs = make(map[string]bool, len(members))
		for _, mid := range members {
			allowedIDs[mid] = true
		}
	}
	if roleID != "" {
		roleIDs := make(map[string]bool)
		var groupIDsWithRole []string
		for offset := 0; ; {
			bp, err := c.tx.PageBindings(c.ctx, store.BindingFilter{RealmID: c.realm.ID, RoleID: roleID, Limit: 200, Offset: offset})
			if err != nil {
				return nil, err
			}
			for _, b := range bp.Items {
				if b.ExpiresAt != nil && !b.ExpiresAt.After(c.now) {
					continue
				}
				if b.SubjectType == authz.SubjectTypeAccount {
					roleIDs[b.SubjectID] = true
				} else if b.SubjectType == authz.SubjectTypeGroup {
					groupIDsWithRole = append(groupIDsWithRole, b.SubjectID)
				}
			}
			offset += len(bp.Items)
			if len(bp.Items) == 0 || offset >= bp.Total {
				break
			}
		}
		for _, gid := range dedupeNonEmpty(groupIDsWithRole) {
			if mids, err := c.tx.ListGroupMemberIDs(c.ctx, c.realm.ID, gid); err == nil {
				for _, mid := range mids {
					roleIDs[mid] = true
				}
			}
		}
		if allowedIDs == nil {
			allowedIDs = roleIDs
		} else {
			for k := range allowedIDs {
				if !roleIDs[k] {
					delete(allowedIDs, k)
				}
			}
		}
	}

	var matched []accountView
	for offset, scanned := 0, 0; scanned < maxFilterScanRows; {
		f.Limit, f.Offset = 200, offset
		p, err := c.tx.PageAccounts(c.ctx, f)
		if err != nil {
			return nil, err
		}
		for _, a := range p.Items {
			scanned++
			if allowedIDs != nil && !allowedIDs[a.ID] {
				continue
			}
			u, err := c.accountView(a)
			if err != nil {
				return nil, err
			}
			if !matchesAccountStatusFilter(statusFilter, u) {
				continue
			}
			if mfaFilter != nil && u.MFA != *mfaFilter {
				continue
			}
			matched = append(matched, u)
		}
		offset += len(p.Items)
		if len(p.Items) == 0 || offset >= p.Total {
			break
		}
	}
	slices.SortFunc(matched, func(a, b accountView) int {
		var cmp int
		switch sortBy {
		case "email":
			cmp = strings.Compare(strings.ToLower(a.Email), strings.ToLower(b.Email))
		case "display_name":
			cmp = strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName))
		case "last_login_at":
			var at, bt time.Time
			if a.LastLoginAt != nil {
				at = *a.LastLoginAt
			}
			if b.LastLoginAt != nil {
				bt = *b.LastLoginAt
			}
			cmp = at.Compare(bt)
		default:
			cmp = a.CreatedAt.Compare(b.CreatedAt)
		}
		if cmp == 0 {
			cmp = strings.Compare(a.ID, b.ID)
		}
		if sortDir == "desc" {
			return -cmp
		}
		return cmp
	})
	return slicePage(c, matched), nil
}

func (c *request) getAccount() (any, error) {
	a, err := c.tx.GetAccount(c.ctx, c.realm.ID, c.id)
	if err != nil {
		return nil, err
	}
	base, err := c.accountView(a)
	if err != nil {
		return nil, err
	}
	sessions, err := c.activeSessions(a.ID)
	if err != nil {
		return nil, err
	}
	groupRefs := []accountGroupRef{}
	if enabled(c.cfg.Features.AllowGroups) {
		groups, err := c.tx.ListGroups(c.ctx, store.GroupFilter{RealmID: c.realm.ID})
		if err != nil {
			return nil, err
		}
		scopes := map[string]string{}
		for _, g := range groups {
			if !slices.Contains(g.MemberIDs, a.ID) {
				continue
			}
			scName, seen := scopes[g.ScopeID]
			if !seen && g.ScopeID != "" {
				if sc, err := c.scope(g.ScopeID); err == nil {
					scName = sc.Name
				}
				scopes[g.ScopeID] = scName
			}
			groupRefs = append(groupRefs, accountGroupRef{ID: g.ID, Name: g.Name, ScopeID: g.ScopeID, ScopeName: scName})
		}
	}
	return accountDetailView{
		accountView:         base,
		AvatarURL:           a.AvatarURL,
		LastLoginIP:         a.LastLoginIP,
		LastLoginMethod:     a.LastLoginMethod,
		ActiveSessionsCount: len(sessions),
		Groups:              groupRefs,
	}, nil
}

func (c *request) listAccountGroups() (any, error) {
	if _, err := c.tx.GetAccount(c.ctx, c.realm.ID, c.id); err != nil {
		return nil, err
	}
	groups, err := c.tx.ListGroups(c.ctx, store.GroupFilter{RealmID: c.realm.ID})
	if err != nil {
		return nil, err
	}
	scopes := map[string]string{}
	out := make([]groupView, 0)
	for _, g := range groups {
		if !slices.Contains(g.MemberIDs, c.id) {
			continue
		}
		scName, seen := scopes[g.ScopeID]
		if !seen && g.ScopeID != "" {
			if sc, err := c.scope(g.ScopeID); err == nil {
				scName = sc.Name
			}
			scopes[g.ScopeID] = scName
		}
		out = append(out, toGroupView(g, scName))
	}
	return slicePage(c, out), nil
}
