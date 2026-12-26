package admin

import (
	"slices"
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
)

type scopeInput struct {
	ID     string          `json:"id"`
	Name   string          `json:"name"`
	Kind   authz.ScopeKind `json:"kind"`
	Parent string          `json:"parent_id"`
	Slug   string          `json:"slug"`
}

func (c *request) listScopes() (any, error) {
	root, err := c.scope(c.realm.RootScopeID)
	if err != nil {
		return nil, err
	}
	nodes, err := c.tx.ListScopeNodes(c.ctx, store.ScopeFilter{RootPath: root.Path, DeletedOnly: c.query.Get("deleted") == "true"})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": domain.NewPage(nodes).Items, "schema": c.rt.Scopes.Schema()}, nil
}

func (c *request) newScope(in scopeInput) (authz.ScopeNode, error) {
	if !enabled(c.cfg.Features.AllowScopesWrite) {
		return authz.ScopeNode{}, iam.ErrForbidden
	}
	if strings.TrimSpace(in.Name) == "" || !in.Kind.Valid() || in.Parent == "" {
		return authz.ScopeNode{}, domain.ErrInvalid
	}
	if err := c.at(in.Parent); err != nil {
		return authz.ScopeNode{}, err
	}
	if err := c.require("scope:nodes.write", in.Parent); err != nil {
		return authz.ScopeNode{}, err
	}
	n, err := c.rt.Scopes.CreateNodeOnTx(c.ctx, c.tx, authz.ScopeNode{ID: in.ID, ParentID: in.Parent, Name: strings.TrimSpace(in.Name), Kind: in.Kind, Slug: in.Slug})
	if err != nil {
		return n, err
	}
	c.event.ScopeID = n.ID
	c.event.ResourceID = n.ID
	return n, nil
}

func (c *request) createScope() (any, error) {
	var in scopeInput
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	return c.newScope(in)
}

func (c *request) updateScope() (any, error) {
	var in struct {
		Name     *string  `json:"name"`
		Boundary []string `json:"boundary"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if err := c.at(c.id); err != nil {
		return nil, err
	}
	n, err := c.scope(c.id)
	if err != nil {
		return nil, err
	}
	if in.Name != nil {
		n.Name = strings.TrimSpace(*in.Name)
		if n.Name == "" {
			return nil, domain.ErrInvalid
		}
	}
	if in.Boundary != nil {
		if err := c.require("scope:nodes.boundary", c.id); err != nil {
			return nil, err
		}
		n.Boundary = in.Boundary
	}
	_, after, err := c.rt.Scopes.UpdateNodeOnTx(c.ctx, c.tx, n)
	return after, err
}

func (c *request) moveScope() (any, error) {
	var in struct {
		Parent string `json:"new_parent_id"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if c.id == c.realm.RootScopeID {
		return nil, iam.ErrForbidden
	}
	if err := c.at(in.Parent); err != nil {
		return nil, err
	}
	if err := c.at(c.id); err != nil {
		return nil, err
	}
	_, after, err := c.rt.Scopes.MoveSubtreeOnTx(c.ctx, c.tx, c.id, in.Parent)
	return after, err
}

func (c *request) deleteScope() (any, error) {
	if err := c.at(c.id); err != nil {
		return nil, err
	}
	return nil, c.rt.Scopes.SoftDeleteOnTx(c.ctx, c.tx, c.id)
}

func (c *request) deletedScope() error {
	root, err := c.scope(c.realm.RootScopeID)
	if err != nil {
		return err
	}
	nodes, err := c.tx.ListScopeNodes(c.ctx, store.ScopeFilter{RootPath: root.Path, DeletedOnly: true})
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if n.ID == c.id {
			// Deleted nodes cannot be authorization targets.
			if err := c.at(n.ParentID); err != nil {
				return err
			}
			c.event.ScopeID = n.ID
			return nil
		}
	}
	return domain.ErrNotFound
}

func (c *request) restoreScope() (any, error) {
	if err := c.deletedScope(); err != nil {
		return nil, err
	}
	if err := c.rt.Scopes.RestoreOnTx(c.ctx, c.tx, c.id); err != nil {
		return nil, err
	}
	return c.tx.GetScopeNode(c.ctx, c.id)
}

func (c *request) purgeScope() (any, error) {
	if err := c.deletedScope(); err != nil {
		return nil, err
	}
	var err error
	c.purged, err = c.rt.Scopes.PurgeSubtreeOnTx(c.ctx, c.tx, c.id)
	return nil, err
}

func (c *request) listRealms() (any, error) {
	realms, err := c.tx.ListRealms(c.ctx)
	if err != nil {
		return nil, err
	}
	for i := range realms {
		realms[i].Metadata = nil
	}
	return domain.NewPage(realms), nil
}

func (c *request) createRealm() (any, error) {
	var in struct {
		id.RealmSpec
		CreateRoot *scopeInput `json:"create_root_scope"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.Metadata != nil {
		return nil, domain.ErrInvalid
	}
	if in.CreateRoot != nil {
		if in.RootScopeID != "" {
			return nil, domain.ErrInvalid
		}
		n, err := c.newScope(*in.CreateRoot)
		if err != nil {
			return nil, err
		}
		in.RootScopeID = n.ID
	}
	if in.RootScopeID == "" {
		in.RootScopeID = authz.RootScopeID
	}
	rm, err := c.rt.Realms.CreateRealmOnTx(c.ctx, c.tx, in.RealmSpec)
	if err != nil {
		return nil, err
	}
	if err := c.validateDefaults(rm, rm.AuthPolicy.DefaultRoleIDs); err != nil {
		return nil, err
	}
	c.event.RealmID, c.event.ResourceID, c.event.ScopeID = rm.ID, rm.ID, rm.RootScopeID
	return rm, nil
}

func (c *request) validateDefaults(rm id.Realm, roles []string) error {
	if len(roles) == 0 {
		return nil
	}
	if err := c.require("iam:bindings.write", rm.RootScopeID); err != nil {
		return err
	}
	for _, rid := range roles {
		if rid == id.SystemOwnerRoleID {
			return iam.ErrForbidden
		}
		b := authz.PolicyBinding{RealmID: rm.ID, ScopeID: rm.RootScopeID, SubjectType: authz.SubjectTypeAccount, SubjectID: c.actor.AccountID, RoleID: rid}
		if err := c.rt.Policy.ValidateBindingWrite(c.ctx, c.tx, c.actor, b); err != nil {
			return err
		}
	}
	return nil
}

func (c *request) persistRealm(before, rm id.Realm) (id.Realm, error) {
	_, after, err := c.rt.Realms.UpdateRealmOnTx(c.ctx, c.tx, rm)
	if err != nil {
		return after, err
	}
	if !slices.Equal(before.AuthPolicy.DefaultRoleIDs, after.AuthPolicy.DefaultRoleIDs) || before.RootScopeID != after.RootScopeID {
		if err := c.validateDefaults(after, after.AuthPolicy.DefaultRoleIDs); err != nil {
			return after, err
		}
	}
	c.event.RealmID, c.event.ResourceID, c.event.ScopeID = after.ID, after.ID, after.RootScopeID
	after.Metadata = nil
	return after, nil
}

func (c *request) updateRealm() (any, error) {
	before, err := c.tx.GetRealm(c.ctx, c.id)
	if err != nil {
		return nil, err
	}
	rm := before.Clone()
	var in struct {
		Name        *string           `json:"name"`
		Description *string           `json:"description"`
		Enabled     *bool             `json:"enabled"`
		Root        *string           `json:"root_scope_id"`
		Boundary    []string          `json:"boundary"`
		Auth        *id.AuthPolicy    `json:"auth_policy"`
		Session     *id.SessionPolicy `json:"session_policy"`
	}
	in.Auth, in.Session = &rm.AuthPolicy, &rm.SessionPolicy
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.Name != nil {
		rm.Name = *in.Name
	}
	if in.Description != nil {
		rm.Description = *in.Description
	}
	if in.Enabled != nil {
		rm.Enabled = *in.Enabled
	}
	if in.Root != nil {
		rm.RootScopeID = *in.Root
	}
	if in.Boundary != nil {
		rm.Boundary = in.Boundary
	}
	return c.persistRealm(before, rm)
}

type policyBundle struct {
	Auth    id.AuthPolicy    `json:"auth_policy"`
	Session id.SessionPolicy `json:"session_policy"`
}

func (c *request) getAuthPolicy() (any, error) {
	return policyBundle{c.realm.AuthPolicy, c.realm.SessionPolicy}, nil
}

func (c *request) updateAuthPolicy() (any, error) {
	rm := c.realm.Clone()
	in := policyBundle{rm.AuthPolicy, rm.SessionPolicy}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	rm.AuthPolicy, rm.SessionPolicy = in.Auth, in.Session
	after, err := c.persistRealm(c.realm, rm)
	if err != nil {
		return nil, err
	}
	return policyBundle{after.AuthPolicy, after.SessionPolicy}, nil
}
