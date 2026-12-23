package memory

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
)

func (s *Store) CreateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, exists := st.scopes[n.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.scopes {
		if other.DeletedAt == nil && other.ParentID == n.ParentID && other.Slug == n.Slug {
			return domain.ErrConflict
		}
	}
	if n.ParentID == "" {
		n.Path = "/" + n.ID
		n.Depth = 0
	} else {
		parent, ok := st.scopes[n.ParentID]
		if !ok || parent.DeletedAt != nil {
			return domain.ErrNotFound
		}
		n.Path = strings.TrimRight(parent.Path, "/") + "/" + n.ID
		n.Depth = parent.Depth + 1
	}
	now := time.Now().UTC()
	if n.CreatedAt.IsZero() {
		n.CreatedAt = now
	}
	if n.UpdatedAt.IsZero() {
		n.UpdatedAt = n.CreatedAt
	}
	st.scopes[n.ID] = n.Clone()
	s.markDirty()
	return nil
}

func (s *Store) GetScopeNode(ctx context.Context, id string) (authz.ScopeNode, error) {
	if err := ctx.Err(); err != nil {
		return authz.ScopeNode{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	n, ok := st.scopes[id]
	if !ok || n.DeletedAt != nil {
		return authz.ScopeNode{}, domain.ErrNotFound
	}
	return n.Clone(), nil
}

func (s *Store) GetScopeNodesByIDs(ctx context.Context, ids []string) ([]authz.ScopeNode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	out := make([]authz.ScopeNode, 0, len(ids))
	for _, id := range ids {
		if n, ok := st.scopes[id]; ok && n.DeletedAt == nil {
			out = append(out, n.Clone())
		}
	}
	return out, nil
}

func (s *Store) ListScopeNodes(ctx context.Context, f store.ScopeFilter) ([]authz.ScopeNode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var out []authz.ScopeNode
	for _, n := range st.scopes {
		if f.DeletedOnly && n.DeletedAt == nil {
			continue
		}
		if !f.IncludeDeleted && !f.DeletedOnly && n.DeletedAt != nil {
			continue
		}
		if f.ParentID != "" && n.ParentID != f.ParentID {
			continue
		}
		if f.Kind != "" && string(n.Kind) != f.Kind {
			continue
		}
		if f.RootPath != "" && n.Path != f.RootPath && !strings.HasPrefix(n.Path, strings.TrimRight(f.RootPath, "/")+"/") {
			continue
		}
		out = append(out, n.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Depth != out[j].Depth {
			return out[i].Depth < out[j].Depth
		}
		return out[i].Path < out[j].Path
	})
	return out, nil
}

func (s *Store) UpdateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	existing, ok := st.scopes[n.ID]
	if !ok {
		return domain.ErrNotFound
	}
	for id, other := range st.scopes {
		if id != n.ID && other.DeletedAt == nil && other.ParentID == n.ParentID && other.Slug == n.Slug {
			return domain.ErrConflict
		}
	}
	n.CreatedAt = existing.CreatedAt
	if n.UpdatedAt.IsZero() {
		n.UpdatedAt = time.Now().UTC()
	}
	st.scopes[n.ID] = n.Clone()
	s.markDirty()
	return nil
}

func (s *Store) MoveScopeSubtree(ctx context.Context, nodeID, newParentID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	node, ok := st.scopes[nodeID]
	if !ok || node.DeletedAt != nil {
		return domain.ErrNotFound
	}
	if nodeID == authz.RootScopeID {
		return authz.ErrRootImmutable
	}
	parent, ok := st.scopes[newParentID]
	if !ok || parent.DeletedAt != nil {
		return domain.ErrNotFound
	}
	oldPrefix := strings.TrimRight(node.Path, "/")
	if parent.Path == oldPrefix || strings.HasPrefix(parent.Path, oldPrefix+"/") {
		return authz.ErrScopeCycle
	}
	for id, other := range st.scopes {
		if id != nodeID && other.DeletedAt == nil && other.ParentID == newParentID && other.Slug == node.Slug {
			return domain.ErrConflict
		}
	}
	newRootPath := strings.TrimRight(parent.Path, "/") + "/" + node.ID
	depthDelta := (parent.Depth + 1) - node.Depth
	now := time.Now().UTC()
	for id, cur := range st.scopes {
		if cur.Path == oldPrefix {
			cur.ParentID = newParentID
			cur.Path = newRootPath
			cur.Depth = parent.Depth + 1
			cur.UpdatedAt = now
			st.scopes[id] = cur
		} else if strings.HasPrefix(cur.Path, oldPrefix+"/") {
			cur.Path = newRootPath + strings.TrimPrefix(cur.Path, oldPrefix)
			cur.Depth += depthDelta
			cur.UpdatedAt = now
			st.scopes[id] = cur
		}
	}
	s.markDirty()
	return nil
}

func (s *Store) SoftDeleteScopeNode(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	target, ok := st.scopes[id]
	if !ok || target.DeletedAt != nil {
		return domain.ErrNotFound
	}
	if id == authz.RootScopeID {
		return authz.ErrRootImmutable
	}
	prefix := strings.TrimRight(target.Path, "/")
	now := time.Now().UTC()
	for sid, n := range st.scopes {
		if n.Path == prefix || strings.HasPrefix(n.Path, prefix+"/") {
			for _, rm := range st.realms {
				if rm.RootScopeID == sid {
					return store.ErrScopeAnchoredRealm
				}
			}
		}
	}
	for sid, n := range st.scopes {
		if (n.Path == prefix || strings.HasPrefix(n.Path, prefix+"/")) && n.DeletedAt == nil {
			ts := now
			n.DeletedAt = &ts
			n.UpdatedAt = ts
			st.scopes[sid] = n
		}
	}
	s.markDirty()
	return nil
}

func (s *Store) RestoreScopeNode(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	target, ok := st.scopes[id]
	if !ok || target.DeletedAt == nil {
		return domain.ErrNotFound
	}
	if target.ParentID != "" {
		if parent, ok := st.scopes[target.ParentID]; !ok || parent.DeletedAt != nil {
			return domain.ErrConflict
		}
	}
	for oid, other := range st.scopes {
		if oid != id && other.DeletedAt == nil && other.ParentID == target.ParentID && other.Slug == target.Slug {
			return domain.ErrConflict
		}
	}
	prefix := strings.TrimRight(target.Path, "/")
	now := time.Now().UTC()
	for sid, n := range st.scopes {
		if (n.Path == prefix || strings.HasPrefix(n.Path, prefix+"/")) && n.DeletedAt != nil {
			n.DeletedAt = nil
			n.UpdatedAt = now
			st.scopes[sid] = n
		}
	}
	s.markDirty()
	return nil
}

func (s *Store) PurgeScopeNode(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	target, ok := st.scopes[id]
	if !ok {
		return domain.ErrNotFound
	}
	if id == authz.RootScopeID {
		return authz.ErrRootImmutable
	}
	prefix := strings.TrimRight(target.Path, "/")
	subtree := make(map[string]struct{})
	for sid, n := range st.scopes {
		if n.Path == prefix || strings.HasPrefix(n.Path, prefix+"/") {
			for _, rm := range st.realms {
				if rm.RootScopeID == sid {
					return store.ErrScopeAnchoredRealm
				}
			}
			subtree[sid] = struct{}{}
		}
	}
	for sid := range subtree {
		delete(st.scopes, sid)
	}
	for bid, b := range st.bindings {
		if _, ok := subtree[b.ScopeID]; ok {
			delete(st.bindings, bid)
		}
	}
	for gid, g := range st.grants {
		if _, ok := subtree[g.ScopeID]; ok {
			delete(st.grants, gid)
		}
	}
	s.markDirty()
	return nil
}

func (s *Store) UpsertRole(ctx context.Context, r authz.PolicyRole) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	now := time.Now().UTC()
	if existing, ok := st.roles[r.ID]; ok {
		r.CreatedAt = existing.CreatedAt
		r.RealmID = existing.RealmID
		r.ScopeID = existing.ScopeID
		r.SystemRealmOnly = existing.SystemRealmOnly
		r.BuiltIn = existing.BuiltIn
	} else if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = now
	}
	st.roles[r.ID] = r.Clone()
	s.markDirty()
	return nil
}

func (s *Store) GetRole(ctx context.Context, id string) (authz.PolicyRole, error) {
	if err := ctx.Err(); err != nil {
		return authz.PolicyRole{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	r, ok := st.roles[id]
	if !ok {
		return authz.PolicyRole{}, domain.ErrNotFound
	}
	return r.Clone(), nil
}

func (s *Store) ListRoles(ctx context.Context, f store.RoleFilter) ([]authz.PolicyRole, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var out []authz.PolicyRole
	for _, r := range st.roles {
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
	return out, nil
}

func (s *Store) DeleteRole(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, ok := st.roles[id]; !ok {
		return domain.ErrNotFound
	}
	for _, b := range st.bindings {
		if b.RoleID == id {
			return store.ErrRoleHasBindings
		}
	}
	for _, r := range st.roles {
		if r.InheritsFrom == id {
			return store.ErrRoleHasChildren
		}
	}
	now := time.Now().UTC()
	for _, inv := range st.invitations {
		if inv.RoleID == id && inv.StatusAt(now) == "pending" {
			return store.ErrRoleHasInvitations
		}
	}
	delete(st.roles, id)
	s.markDirty()
	return nil
}

func (s *Store) CreateBinding(ctx context.Context, b authz.PolicyBinding) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, exists := st.bindings[b.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.bindings {
		if other.RealmID == b.RealmID && other.ScopeID == b.ScopeID && other.SubjectType == b.SubjectType && other.SubjectID == b.SubjectID && other.RoleID == b.RoleID {
			return domain.ErrConflict
		}
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now().UTC()
	}
	st.bindings[b.ID] = b.Clone()
	s.markDirty()
	return nil
}

func (s *Store) GetBinding(ctx context.Context, id string) (authz.PolicyBinding, error) {
	if err := ctx.Err(); err != nil {
		return authz.PolicyBinding{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	b, ok := st.bindings[id]
	if !ok {
		return authz.PolicyBinding{}, domain.ErrNotFound
	}
	return b.Clone(), nil
}

func (s *Store) ListBindingsByScopes(ctx context.Context, realmID string, scopeIDs []string) ([]authz.PolicyBinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var out []authz.PolicyBinding
	for _, b := range st.bindings {
		if b.RealmID == realmID && slices.Contains(scopeIDs, b.ScopeID) {
			out = append(out, b.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) ListAllBindings(ctx context.Context) ([]authz.PolicyBinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	out := make([]authz.PolicyBinding, 0, len(st.bindings))
	for _, b := range st.bindings {
		out = append(out, b.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) PageBindings(ctx context.Context, f store.BindingFilter) (domain.Page[authz.PolicyBinding], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[authz.PolicyBinding]{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var list []authz.PolicyBinding
	for _, b := range st.bindings {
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
	items, total := slicePage(list, f.Limit, f.Offset)
	p := domain.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = f.Offset
	return p, nil
}

func (s *Store) DeleteBinding(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, ok := st.bindings[id]; !ok {
		return domain.ErrNotFound
	}
	delete(st.bindings, id)
	s.markDirty()
	return nil
}

func (s *Store) CreateGrant(ctx context.Context, g authz.ResourceGrant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, exists := st.grants[g.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.grants {
		if other.RealmID == g.RealmID && other.ScopeID == g.ScopeID && other.ResourceType == g.ResourceType && other.ResourceID == g.ResourceID && other.SubjectType == g.SubjectType && other.SubjectID == g.SubjectID && other.Action == g.Action {
			return domain.ErrConflict
		}
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}
	st.grants[g.ID] = g.Clone()
	s.markDirty()
	return nil
}

func (s *Store) GetGrant(ctx context.Context, id string) (authz.ResourceGrant, error) {
	if err := ctx.Err(); err != nil {
		return authz.ResourceGrant{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	g, ok := st.grants[id]
	if !ok {
		return authz.ResourceGrant{}, domain.ErrNotFound
	}
	return g.Clone(), nil
}

func (s *Store) ListGrantsForResource(ctx context.Context, realmID, scopeID, resourceType, resourceID string) ([]authz.ResourceGrant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var out []authz.ResourceGrant
	for _, g := range st.grants {
		if g.RealmID == realmID && g.ScopeID == scopeID && g.ResourceType == resourceType && g.ResourceID == resourceID {
			out = append(out, g.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) PageGrants(ctx context.Context, f store.GrantFilter) (domain.Page[authz.ResourceGrant], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[authz.ResourceGrant]{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var list []authz.ResourceGrant
	for _, g := range st.grants {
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
	items, total := slicePage(list, f.Limit, f.Offset)
	p := domain.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = f.Offset
	return p, nil
}

func (s *Store) DeleteGrant(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	if _, ok := st.grants[id]; !ok {
		return domain.ErrNotFound
	}
	delete(st.grants, id)
	s.markDirty()
	return nil
}

func (s *Store) AppendAudit(ctx context.Context, ev domainaudit.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	for _, other := range st.audits {
		if other.ID == ev.ID {
			return domain.ErrConflict
		}
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	st.audits = append(st.audits, ev)
	return nil
}

func (s *Store) PageAudits(ctx context.Context, f domainaudit.Filter) (domain.Page[domainaudit.Event], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domainaudit.Event]{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var list []domainaudit.Event
	for _, ev := range st.audits {
		if f.RealmID != "" && ev.RealmID != f.RealmID {
			continue
		}
		if f.ScopeID != "" && ev.ScopeID != f.ScopeID {
			continue
		}
		if f.ScopeIDs != nil && !slices.Contains(f.ScopeIDs, ev.ScopeID) {
			continue
		}
		if f.ResourceType != "" && ev.ResourceType != f.ResourceType {
			continue
		}
		if f.ResourceID != "" && ev.ResourceID != f.ResourceID {
			continue
		}
		if f.ActorID != "" && ev.ActorID != f.ActorID {
			continue
		}
		if f.Action != "" && ev.Action != f.Action {
			continue
		}
		if f.Result != "" && ev.Result != f.Result {
			continue
		}
		if f.Since != nil && ev.OccurredAt.Before(*f.Since) {
			continue
		}
		if f.Until != nil && !ev.OccurredAt.Before(*f.Until) {
			continue
		}
		if f.Search != "" && !(containsFold(ev.Action, f.Search) || containsFold(ev.Target, f.Search) || containsFold(ev.ActorName, f.Search)) {
			continue
		}
		list = append(list, ev)
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].OccurredAt.Equal(list[j].OccurredAt) {
			return list[i].OccurredAt.After(list[j].OccurredAt)
		}
		return list[i].ID > list[j].ID
	})
	items, total := slicePage(list, f.Limit, f.Offset)
	p := domain.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = f.Offset
	return p, nil
}

func (s *Store) PruneAudits(ctx context.Context, before time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	st, unlock := s.writeLock()
	defer unlock()
	kept := st.audits[:0]
	var pruned int64
	for _, ev := range st.audits {
		if ev.OccurredAt.Before(before) {
			pruned++
		} else {
			kept = append(kept, ev)
		}
	}
	st.audits = kept
	return pruned, nil
}

func (s *Store) AppendLoginEvent(ctx context.Context, ev domainaudit.LoginEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, unlock := s.writeLock()
	defer unlock()
	for _, other := range st.loginEvents {
		if other.ID == ev.ID {
			return domain.ErrConflict
		}
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	st.loginEvents = append(st.loginEvents, ev)
	return nil
}

func (s *Store) PageLoginEvents(ctx context.Context, f store.LoginEventFilter) (domain.Page[domainaudit.LoginEvent], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domainaudit.LoginEvent]{}, err
	}
	st, unlock := s.readLock()
	defer unlock()
	var list []domainaudit.LoginEvent
	for _, ev := range st.loginEvents {
		if f.RealmID != "" && ev.RealmID != f.RealmID {
			continue
		}
		if f.AccountID != "" && ev.AccountID != f.AccountID {
			continue
		}
		if f.IP != "" && ev.IP != f.IP {
			continue
		}
		if f.Method != "" && ev.Method != f.Method {
			continue
		}
		if f.Result != "" && ev.Result != f.Result {
			continue
		}
		if f.Since != nil && ev.OccurredAt.Before(*f.Since) {
			continue
		}
		if f.Until != nil && !ev.OccurredAt.Before(*f.Until) {
			continue
		}
		list = append(list, ev)
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].OccurredAt.Equal(list[j].OccurredAt) {
			return list[i].OccurredAt.After(list[j].OccurredAt)
		}
		return list[i].ID > list[j].ID
	})
	items, total := slicePage(list, f.Limit, f.Offset)
	p := domain.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = f.Offset
	return p, nil
}

func (s *Store) PruneLoginEvents(ctx context.Context, before time.Time) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	st, unlock := s.writeLock()
	defer unlock()
	kept := st.loginEvents[:0]
	var pruned int64
	for _, ev := range st.loginEvents {
		if ev.OccurredAt.Before(before) {
			pruned++
		} else {
			kept = append(kept, ev)
		}
	}
	st.loginEvents = kept
	return pruned, nil
}
