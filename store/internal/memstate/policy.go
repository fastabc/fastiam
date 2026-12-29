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

func (st *State) UpsertRole(r authz.PolicyRole) error {
	now := time.Now().UTC()
	if existing, ok := st.Roles[r.ID]; ok {
		if existing.RealmID != r.RealmID ||
			existing.ScopeID != r.ScopeID ||
			existing.SystemRealmOnly != r.SystemRealmOnly ||
			existing.BuiltIn != r.BuiltIn {
			return domain.ErrConflict
		}
		r.CreatedAt = existing.CreatedAt
	} else if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = now
	}
	if r.Rules == nil {
		r.Rules = map[string]authz.Effect{}
	}
	st.cowRoles()
	st.Roles[r.ID] = r.Clone()
	st.emit("roles", r.ID, false)
	return nil
}

func (st *State) GetRole(id string) (authz.PolicyRole, error) {
	r, ok := st.Roles[id]
	if !ok {
		return authz.PolicyRole{}, domain.ErrNotFound
	}
	return r.Clone(), nil
}

func (st *State) ListRoles(f store.RoleFilter) []authz.PolicyRole {
	var out []authz.PolicyRole
	for _, r := range st.Roles {
		if f.RealmID != "" {
			if f.IncludeShared {
				if r.RealmID != f.RealmID && r.RealmID != "" {
					continue
				}
			} else if r.RealmID != f.RealmID {
				continue
			}
		}
		if f.ScopeID != "" && r.ScopeID != f.ScopeID {
			continue
		}
		if f.SystemRealmOnly != nil && r.SystemRealmOnly != *f.SystemRealmOnly {
			continue
		}
		out = append(out, r.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (st *State) DeleteRole(id string) error {
	if _, ok := st.Roles[id]; !ok {
		return domain.ErrNotFound
	}
	for _, b := range st.Bindings {
		if b.RoleID == id {
			return store.ErrRoleHasBindings
		}
	}
	for _, r := range st.Roles {
		if r.InheritsFrom == id {
			return store.ErrRoleHasChildren
		}
	}
	now := time.Now().UTC()
	for _, inv := range st.Invitations {
		if inv.RoleID == id && inv.StatusAt(now) == domainid.InvitationPending {
			return store.ErrRoleHasInvitations
		}
	}
	st.cowRoles()
	delete(st.Roles, id)
	st.emit("roles", id, true)
	return nil
}

func (st *State) CreateBinding(b authz.PolicyBinding) error {
	if _, exists := st.Bindings[b.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.Bindings {
		if other.RealmID == b.RealmID && other.ScopeID == b.ScopeID && other.SubjectType == b.SubjectType && other.SubjectID == b.SubjectID && other.RoleID == b.RoleID {
			return domain.ErrConflict
		}
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now().UTC()
	}
	st.cowBindings()
	st.Bindings[b.ID] = b.Clone()
	st.emit("bindings", b.ID, false)
	return nil
}

func (st *State) GetBinding(id string) (authz.PolicyBinding, error) {
	b, ok := st.Bindings[id]
	if !ok {
		return authz.PolicyBinding{}, domain.ErrNotFound
	}
	return b.Clone(), nil
}

func (st *State) ListBindingsByScopes(realmID string, scopeIDs []string) []authz.PolicyBinding {
	if strings.TrimSpace(realmID) == "" || len(scopeIDs) == 0 {
		return []authz.PolicyBinding{}
	}
	var out []authz.PolicyBinding
	for _, b := range st.Bindings {
		if b.RealmID == realmID && slices.Contains(scopeIDs, b.ScopeID) {
			out = append(out, b.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (st *State) ListAllBindings() []authz.PolicyBinding {
	out := make([]authz.PolicyBinding, 0, len(st.Bindings))
	for _, b := range st.Bindings {
		out = append(out, b.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (st *State) PageBindings(f store.BindingFilter) pagex.Page[authz.PolicyBinding] {
	var list []authz.PolicyBinding
	for _, b := range st.Bindings {
		if f.RealmID != "" && b.RealmID != f.RealmID {
			continue
		}
		if f.ScopeID != "" && b.ScopeID != f.ScopeID {
			continue
		}
		if f.ScopeIDs != nil && !slices.Contains(f.ScopeIDs, b.ScopeID) {
			continue
		}
		if f.SubjectType != "" && b.SubjectType != f.SubjectType {
			continue
		}
		if f.SubjectID != "" && b.SubjectID != f.SubjectID {
			continue
		}
		if f.RoleID != "" && b.RoleID != f.RoleID {
			continue
		}
		list = append(list, b.Clone())
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	items, total := SlicePage(list, f.Limit, f.Offset)
	p := pagex.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = max(0, f.Offset)
	return p
}

func (st *State) DeleteBinding(id string) error {
	if _, ok := st.Bindings[id]; !ok {
		return domain.ErrNotFound
	}
	st.cowBindings()
	delete(st.Bindings, id)
	st.emit("bindings", id, true)
	return nil
}

func (st *State) CreateGrant(g authz.ResourceGrant) error {
	if _, exists := st.Grants[g.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.Grants {
		if other.RealmID == g.RealmID && other.ScopeID == g.ScopeID && other.ResourceType == g.ResourceType && other.ResourceID == g.ResourceID && other.SubjectType == g.SubjectType && other.SubjectID == g.SubjectID && other.Action == g.Action {
			return domain.ErrConflict
		}
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}
	st.cowGrants()
	st.Grants[g.ID] = g.Clone()
	st.emit("grants", g.ID, false)
	return nil
}

func (st *State) GetGrant(id string) (authz.ResourceGrant, error) {
	g, ok := st.Grants[id]
	if !ok {
		return authz.ResourceGrant{}, domain.ErrNotFound
	}
	return g.Clone(), nil
}

func (st *State) ListGrantsForResource(realmID, scopeID, resourceType, resourceID string) []authz.ResourceGrant {
	if strings.TrimSpace(realmID) == "" {
		return []authz.ResourceGrant{}
	}
	var out []authz.ResourceGrant
	for _, g := range st.Grants {
		if g.RealmID == realmID && g.ScopeID == scopeID && g.ResourceType == resourceType && g.ResourceID == resourceID {
			out = append(out, g.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (st *State) PageGrants(f store.GrantFilter) pagex.Page[authz.ResourceGrant] {
	var list []authz.ResourceGrant
	for _, g := range st.Grants {
		if f.RealmID != "" && g.RealmID != f.RealmID {
			continue
		}
		if f.ScopeID != "" && g.ScopeID != f.ScopeID {
			continue
		}
		if f.ScopeIDs != nil && !slices.Contains(f.ScopeIDs, g.ScopeID) {
			continue
		}
		if f.ResourceType != "" && g.ResourceType != f.ResourceType {
			continue
		}
		if f.ResourceID != "" && g.ResourceID != f.ResourceID {
			continue
		}
		if f.SubjectType != "" && g.SubjectType != f.SubjectType {
			continue
		}
		if f.SubjectID != "" && g.SubjectID != f.SubjectID {
			continue
		}
		if f.Action != "" && g.Action != f.Action {
			continue
		}
		list = append(list, g.Clone())
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	items, total := SlicePage(list, f.Limit, f.Offset)
	p := pagex.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = max(0, f.Offset)
	return p
}

func (st *State) DeleteGrant(id string) error {
	if _, ok := st.Grants[id]; !ok {
		return domain.ErrNotFound
	}
	st.cowGrants()
	delete(st.Grants, id)
	st.emit("grants", id, true)
	return nil
}
