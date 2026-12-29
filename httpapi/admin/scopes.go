package admin

import (
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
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
	return map[string]any{"items": pagex.NewPage(nodes).Items, "schema": c.rt.Scopes.Schema()}, nil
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
