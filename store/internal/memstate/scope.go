package memstate

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
)

func (st *State) CreateScopeNode(n authz.ScopeNode) error {
	if _, exists := st.Scopes[n.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.Scopes {
		if other.DeletedAt == nil && other.ParentID == n.ParentID && other.Slug == n.Slug {
			return domain.ErrConflict
		}
	}
	if n.ParentID == "" {
		n.Path = "/" + n.ID
		n.Depth = 0
	} else {
		parent, ok := st.Scopes[n.ParentID]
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
	st.cowScopes()
	st.Scopes[n.ID] = n.Clone()
	st.emit("scopes", n.ID, false)
	return nil
}

func (st *State) GetScopeNode(id string) (authz.ScopeNode, error) {
	n, ok := st.Scopes[id]
	if !ok || n.DeletedAt != nil {
		return authz.ScopeNode{}, domain.ErrNotFound
	}
	return n.Clone(), nil
}

func (st *State) GetScopeNodesByIDs(ids []string) []authz.ScopeNode {
	seen := make(map[string]struct{}, len(ids))
	out := make([]authz.ScopeNode, 0, len(ids))
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if n, ok := st.Scopes[id]; ok && n.DeletedAt == nil {
			out = append(out, n.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Depth != out[j].Depth {
			return out[i].Depth < out[j].Depth
		}
		return out[i].Path < out[j].Path
	})
	return out
}

func (st *State) ListScopeNodes(f store.ScopeFilter) []authz.ScopeNode {
	rootPath := strings.TrimRight(f.RootPath, "/")
	var out []authz.ScopeNode
	for _, n := range st.Scopes {
		if f.DeletedOnly && n.DeletedAt == nil {
			continue
		}
		if !f.IncludeDeleted && !f.DeletedOnly && n.DeletedAt != nil {
			continue
		}
		if f.ParentID != "" && n.ParentID != f.ParentID {
			continue
		}
		if f.Kind != "" && n.Kind != f.Kind {
			continue
		}
		if rootPath != "" && n.Path != rootPath && !strings.HasPrefix(n.Path, rootPath+"/") {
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
	return out
}

func (st *State) UpdateScopeNode(n authz.ScopeNode) error {
	existing, ok := st.Scopes[n.ID]
	if !ok || existing.DeletedAt != nil {
		return domain.ErrNotFound
	}
	// Preserve structural topology and soft-delete state so materialized paths cannot be corrupted.
	n.ParentID = existing.ParentID
	n.Path = existing.Path
	n.Depth = existing.Depth
	n.DeletedAt = nil
	n.CreatedAt = existing.CreatedAt
	for id, other := range st.Scopes {
		if id != n.ID && other.DeletedAt == nil && other.ParentID == existing.ParentID && other.Slug == n.Slug {
			return domain.ErrConflict
		}
	}
	if n.UpdatedAt.IsZero() {
		n.UpdatedAt = time.Now().UTC()
	}
	st.cowScopes()
	st.Scopes[n.ID] = n.Clone()
	st.emit("scopes", n.ID, false)
	return nil
}

func (st *State) MoveScopeSubtree(nodeID, newParentID string) error {
	node, ok := st.Scopes[nodeID]
	if !ok || node.DeletedAt != nil {
		return domain.ErrNotFound
	}
	if nodeID == authz.RootScopeID || node.ParentID == "" {
		return fmt.Errorf("%w: %w", domain.ErrConflict, authz.ErrRootImmutable)
	}
	parent, ok := st.Scopes[newParentID]
	if !ok || parent.DeletedAt != nil {
		return domain.ErrNotFound
	}
	oldPrefix := strings.TrimRight(node.Path, "/")
	if parent.Path == oldPrefix || strings.HasPrefix(parent.Path, oldPrefix+"/") {
		return fmt.Errorf("%w: %w", domain.ErrConflict, authz.ErrScopeCycle)
	}
	for id, other := range st.Scopes {
		if id != nodeID && other.DeletedAt == nil && other.ParentID == newParentID && other.Slug == node.Slug {
			return domain.ErrConflict
		}
	}
	newRootPath := strings.TrimRight(parent.Path, "/") + "/" + node.ID
	depthDelta := (parent.Depth + 1) - node.Depth
	now := time.Now().UTC()
	st.cowScopes()
	for id, cur := range st.Scopes {
		if cur.Path == oldPrefix {
			cur.ParentID = newParentID
			cur.Path = newRootPath
			cur.Depth = parent.Depth + 1
			cur.UpdatedAt = now
			st.Scopes[id] = cur
			st.emit("scopes", id, false)
		} else if strings.HasPrefix(cur.Path, oldPrefix+"/") {
			cur.Path = newRootPath + strings.TrimPrefix(cur.Path, oldPrefix)
			cur.Depth += depthDelta
			cur.UpdatedAt = now
			st.Scopes[id] = cur
			st.emit("scopes", id, false)
		}
	}
	return nil
}

func (st *State) SoftDeleteScopeNode(id string) error {
	target, ok := st.Scopes[id]
	if !ok || target.DeletedAt != nil {
		return domain.ErrNotFound
	}
	if id == authz.RootScopeID || target.ParentID == "" {
		return fmt.Errorf("%w: %w", domain.ErrConflict, authz.ErrRootImmutable)
	}
	prefix := strings.TrimRight(target.Path, "/")
	for sid, n := range st.Scopes {
		if (n.Path == prefix || strings.HasPrefix(n.Path, prefix+"/")) && n.DeletedAt == nil {
			for _, rm := range st.Realms {
				if !rm.System && rm.RootScopeID == sid {
					return store.ErrScopeAnchoredRealm
				}
			}
		}
	}
	now := time.Now().UTC()
	epoch := NextDeletedEpoch(now)
	st.cowScopes()
	st.cowScopeEpochs()
	for sid, n := range st.Scopes {
		if (n.Path == prefix || strings.HasPrefix(n.Path, prefix+"/")) && n.DeletedAt == nil {
			ts := now
			n.DeletedAt = &ts
			n.UpdatedAt = ts
			st.Scopes[sid] = n
			st.ScopeDeletedEpoch[sid] = epoch
			st.emit("scopes", sid, false)
		}
	}
	return nil
}

func (st *State) RestoreScopeNode(id string) error {
	target, ok := st.Scopes[id]
	if !ok || target.DeletedAt == nil {
		return domain.ErrNotFound
	}
	if target.ParentID != "" {
		if parent, ok := st.Scopes[target.ParentID]; !ok || parent.DeletedAt != nil {
			return domain.ErrConflict
		}
	}
	targetEpoch := st.ScopeDeletedEpoch[id]
	prefix := strings.TrimRight(target.Path, "/")
	toRestore := make(map[string]authz.ScopeNode)
	for sid, n := range st.Scopes {
		if (n.Path != prefix && !strings.HasPrefix(n.Path, prefix+"/")) || n.DeletedAt == nil {
			continue
		}
		if targetEpoch != 0 {
			if st.ScopeDeletedEpoch[sid] != targetEpoch {
				continue
			}
		} else if !n.DeletedAt.Equal(*target.DeletedAt) {
			continue
		}
		toRestore[sid] = n
	}
	// Check sibling slug uniqueness against all currently live nodes before mutating.
	for sid, cand := range toRestore {
		for oid, other := range st.Scopes {
			if oid != sid && other.DeletedAt == nil && other.ParentID == cand.ParentID && other.Slug == cand.Slug {
				return domain.ErrConflict
			}
		}
	}
	now := time.Now().UTC()
	st.cowScopes()
	st.cowScopeEpochs()
	for sid, n := range toRestore {
		n.DeletedAt = nil
		n.UpdatedAt = now
		st.Scopes[sid] = n
		delete(st.ScopeDeletedEpoch, sid)
		st.emit("scopes", sid, false)
	}
	return nil
}

func (st *State) PurgeScopeNode(id string) error {
	target, ok := st.Scopes[id]
	if !ok {
		return domain.ErrNotFound
	}
	if id == authz.RootScopeID || target.ParentID == "" {
		return fmt.Errorf("%w: %w", domain.ErrConflict, authz.ErrRootImmutable)
	}
	if target.DeletedAt == nil {
		return domain.ErrConflict
	}
	prefix := strings.TrimRight(target.Path, "/")
	subtree := make(map[string]struct{})
	for sid, n := range st.Scopes {
		if n.Path == prefix || strings.HasPrefix(n.Path, prefix+"/") {
			for _, rm := range st.Realms {
				if !rm.System && rm.RootScopeID == sid {
					return store.ErrScopeAnchoredRealm
				}
			}
			subtree[sid] = struct{}{}
		}
	}
	st.cowScopes()
	st.cowScopeEpochs()
	for sid := range subtree {
		delete(st.Scopes, sid)
		delete(st.ScopeDeletedEpoch, sid)
		st.emit("scopes", sid, true)
	}

	purgedGroups := make(map[string]struct{})
	for gid, g := range st.Groups {
		if _, ok := subtree[g.ScopeID]; ok {
			st.cowGroups()
			delete(st.Groups, gid)
			st.emit("groups", gid, true)
			purgedGroups[gid] = struct{}{}
		}
	}
	if len(purgedGroups) > 0 {
		for mk := range st.GroupMembers {
			if _, ok := purgedGroups[mk.GroupID]; ok {
				st.cowGroupMembers()
				delete(st.GroupMembers, mk)
				st.emit("group_members", mk.GroupID+"/"+mk.AccountID, true)
			}
		}
	}
	for bid, b := range st.Bindings {
		if _, ok := subtree[b.ScopeID]; ok {
			st.cowBindings()
			delete(st.Bindings, bid)
			st.emit("bindings", bid, true)
		}
	}
	for gid, g := range st.Grants {
		if _, ok := subtree[g.ScopeID]; ok {
			st.cowGrants()
			delete(st.Grants, gid)
			st.emit("grants", gid, true)
		}
	}
	for iid, inv := range st.Invitations {
		if _, ok := subtree[inv.ScopeID]; ok {
			st.cowInvitations()
			delete(st.Invitations, iid)
			st.emit("invitations", iid, true)
		}
	}
	for cid, cr := range st.Credentials {
		if _, ok := subtree[cr.ScopeID]; ok {
			st.cowCredentials()
			delete(st.Credentials, cid)
			st.emit("credentials", cid, true)
			if isTokenCredType(cr.Type) && cr.SecretHash != "" {
				st.emit("idx/cred_hash", string(cr.Type)+"/"+cr.SecretHash, true)
			}
		}
	}
	for rid, role := range st.Roles {
		if !role.BuiltIn {
			if _, ok := subtree[role.ScopeID]; ok {
				st.cowRoles()
				delete(st.Roles, rid)
				st.emit("roles", rid, true)
			}
		}
	}
	return nil
}
