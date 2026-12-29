package iam

import (
	"context"
	"fmt"
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
)

// guardRealmRootChange runs inside the caller's policy transaction. The new
// root must be live and retain all scoped references, including references to
// soft-deleted descendants which may be restored later.
func (r *RealmRegistry) guardRealmRootChange(ctx context.Context, tx storage.Store, before, after domainid.Realm) error {
	if before.RootScopeID == after.RootScopeID {
		return nil
	}
	realmID := before.ID
	nodes, err := tx.ListScopeNodes(ctx, storage.ScopeFilter{IncludeDeleted: true})
	if err != nil {
		return err
	}
	var nextRoot authz.ScopeNode
	pathByID := make(map[string]string, len(nodes))
	for _, n := range nodes {
		pathByID[n.ID] = n.Path
		if n.ID == after.RootScopeID && n.DeletedAt == nil {
			nextRoot = n
		}
	}
	if nextRoot.Path == "" {
		return fmt.Errorf("%w: root_scope_id does not exist", ErrInvalidRealm)
	}
	withinNext := func(scopeID string) bool {
		p, ok := pathByID[scopeID]
		return ok && scope.IsWithinSubtree(p, nextRoot.Path)
	}

	var outGroups, outRoles, outBindings, outGrants, outInvites, outClients int

	groups, err := tx.ListGroups(ctx, storage.GroupFilter{RealmID: realmID})
	if err != nil {
		return err
	}
	for _, g := range groups {
		if !withinNext(g.ScopeID) {
			outGroups++
		}
	}

	roles, err := tx.ListRoles(ctx, storage.RoleFilter{RealmID: realmID})
	if err != nil {
		return err
	}
	for _, role := range roles {
		if !withinNext(role.ScopeID) {
			outRoles++
		}
	}

	bindings, err := tx.ListAllBindings(ctx)
	if err != nil {
		return err
	}
	for _, b := range bindings {
		if b.RealmID == realmID && !withinNext(b.ScopeID) {
			outBindings++
		}
	}

	const pageSize = 200
	for offset := 0; ; offset += pageSize {
		page, err := tx.PageGrants(ctx, storage.GrantFilter{
			RealmID: realmID,
			Limit:   pageSize,
			Offset:  offset,
		})
		if err != nil {
			return err
		}
		for _, g := range page.Items {
			if !withinNext(g.ScopeID) {
				outGrants++
			}
		}
		if len(page.Items) == 0 || offset+len(page.Items) >= page.Total {
			break
		}
	}

	now := r.clock()
	for offset := 0; ; offset += pageSize {
		page, err := tx.PageInvitations(ctx, storage.InvitationFilter{
			RealmID: realmID,
			Status:  domainid.InvitationPending,
			Limit:   pageSize,
			Offset:  offset,
		}, now)
		if err != nil {
			return err
		}
		for _, inv := range page.Items {
			if !withinNext(inv.ScopeID) {
				outInvites++
			}
		}
		if len(page.Items) == 0 || offset+len(page.Items) >= page.Total {
			break
		}
	}

	clients, err := tx.ListClients(ctx, realmID)
	if err != nil {
		return err
	}
	for _, cl := range clients {
		if cl.ClientCredentials != nil && cl.ClientCredentials.ScopeID != "" && !withinNext(cl.ClientCredentials.ScopeID) {
			outClients++
		}
	}

	parts := make([]string, 0, 6)
	if outGroups > 0 {
		parts = append(parts, fmt.Sprintf("%d group(s)", outGroups))
	}
	if outRoles > 0 {
		parts = append(parts, fmt.Sprintf("%d role(s)", outRoles))
	}
	if outBindings > 0 {
		parts = append(parts, fmt.Sprintf("%d binding(s)", outBindings))
	}
	if outGrants > 0 {
		parts = append(parts, fmt.Sprintf("%d grant(s)", outGrants))
	}
	if outInvites > 0 {
		parts = append(parts, fmt.Sprintf("%d pending invitation(s)", outInvites))
	}
	if outClients > 0 {
		parts = append(parts, fmt.Sprintf("%d machine client(s)", outClients))
	}
	if len(parts) > 0 {
		return fmt.Errorf("%w: cannot move realm root_scope_id to %q: %s lie outside target subtree", domain.ErrConflict, nextRoot.ID, strings.Join(parts, ", "))
	}
	return nil
}
