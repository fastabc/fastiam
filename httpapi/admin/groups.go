package admin

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

type groupView struct {
	ID          string    `json:"id"`
	RealmID     string    `json:"realm_id"`
	ScopeID     string    `json:"scope_id"`
	ScopeName   string    `json:"scope_name,omitempty"`
	ParentID    string    `json:"parent_id,omitempty"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	MemberCount int       `json:"member_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func toGroupView(g id.Group, scopeName string) groupView {
	return groupView{
		ID: g.ID, RealmID: g.RealmID, ScopeID: g.ScopeID, ScopeName: scopeName,
		ParentID: g.ParentID, Name: g.Name, Description: g.Description,
		MemberCount: len(g.MemberIDs), CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt,
	}
}

func (c *request) listGroups() (any, error) {
	f := store.GroupFilter{RealmID: c.realm.ID, ScopeID: c.query.Get("scope_id"), Search: c.query.Get("q")}
	if f.ScopeID != "" {
		if err := c.at(f.ScopeID); err != nil {
			return nil, err
		}
	}
	sortBy, sortDir, err := parseSort(c.query, "name", "asc", "name", "created_at", "member_count")
	if err != nil {
		return nil, err
	}
	groups, err := c.tx.ListGroups(c.ctx, f)
	if err != nil {
		return nil, err
	}
	scopes := make(map[string]string, len(groups))
	out := make([]groupView, 0, len(groups))
	for _, g := range groups {
		scName, seen := scopes[g.ScopeID]
		if !seen && g.ScopeID != "" {
			if sc, err := c.scope(g.ScopeID); err == nil {
				scName = sc.Name
			} else if !errors.Is(err, domain.ErrNotFound) && !errors.Is(err, iam.ErrForbidden) {
				return nil, err
			}
			scopes[g.ScopeID] = scName
		}
		out = append(out, toGroupView(g, scName))
	}
	if c.query.Get("sort") != "" || c.query.Get("sort_by") != "" || c.query.Get("sort_dir") != "" {
		slices.SortFunc(out, func(a, b groupView) int {
			var cmp int
			switch sortBy {
			case "member_count":
				cmp = a.MemberCount - b.MemberCount
			case "created_at":
				cmp = a.CreatedAt.Compare(b.CreatedAt)
			default:
				cmp = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
			}
			if cmp == 0 {
				cmp = strings.Compare(a.ID, b.ID)
			}
			if sortDir == "desc" {
				return -cmp
			}
			return cmp
		})
	}
	return slicePage(c, out), nil
}

type groupInput struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Scope       string  `json:"scope_id"`
	Parent      *string `json:"parent_id"`
}

func (c *request) patchGroup(g *id.Group) error {
	var in groupInput
	if err := c.decode(&in); err != nil {
		return err
	}
	if in.Name != nil {
		g.Name = strings.TrimSpace(*in.Name)
	}
	if g.Name == "" || len(g.Name) > 255 {
		return domain.ErrInvalid
	}
	if in.Description != nil {
		g.Description = *in.Description
	}
	if g.ScopeID == "" {
		g.ScopeID = in.Scope
	} else if in.Scope != "" && in.Scope != g.ScopeID {
		return domain.ErrInvalid
	}
	if err := c.at(g.ScopeID); err != nil {
		return err
	}
	if in.Parent != nil {
		if *in.Parent != "" {
			parent, err := c.editGroup(*in.Parent, true)
			if err != nil {
				return err
			}
			if parent.ScopeID != g.ScopeID {
				return iam.ErrForbidden
			}
			if err := c.walkParents(parent, func(p id.Group) error {
				if p.ID == g.ID {
					return domain.ErrInvalid
				}
				return nil
			}); err != nil {
				return err
			}
		}
		g.ParentID = *in.Parent
	}
	g.UpdatedAt = c.now
	return nil
}

func (c *request) createGroup() (any, error) {
	key, err := cryptox.RandomID("grp")
	if err != nil {
		return nil, err
	}
	g := id.Group{ID: key, RealmID: c.realm.ID, CreatedAt: c.now}
	if err := c.patchGroup(&g); err != nil {
		return nil, err
	}
	c.event.ResourceID = g.ID
	return g, c.tx.CreateGroup(c.ctx, g)
}

func (c *request) walkParents(g id.Group, visit func(id.Group) error) error {
	seen := map[string]bool{}
	for {
		if seen[g.ID] {
			return domain.ErrInvalid
		}
		seen[g.ID] = true
		if err := visit(g); err != nil {
			return err
		}
		if g.ParentID == "" {
			return nil
		}
		next, err := c.tx.GetGroup(c.ctx, c.realm.ID, g.ParentID)
		if err != nil {
			return err
		}
		g = next
	}
}

// delegate requires the actor to be able to write every binding and grant
// held directly by subject, as if it were creating them now.
func (c *request) delegate(subjectType authz.SubjectType, subjectID string) error {
	f := store.BindingFilter{RealmID: c.realm.ID, SubjectType: subjectType, SubjectID: subjectID, Limit: 200}
	for {
		page, err := c.tx.PageBindings(c.ctx, f)
		if err != nil {
			return err
		}
		for _, b := range page.Items {
			if err := c.require("iam:bindings.write", b.ScopeID); err != nil {
				return err
			}
			if err := c.rt.Policy.ValidateBindingWrite(c.ctx, c.tx, c.actor, b); err != nil {
				return err
			}
		}
		f.Offset += len(page.Items)
		if len(page.Items) == 0 || f.Offset >= page.Total {
			break
		}
	}
	gf := store.GrantFilter{RealmID: c.realm.ID, SubjectType: subjectType, SubjectID: subjectID, Limit: 200}
	for {
		page, err := c.tx.PageGrants(c.ctx, gf)
		if err != nil {
			return err
		}
		for _, grant := range page.Items {
			if err := c.require("iam:bindings.write", grant.ScopeID); err != nil {
				return err
			}
			if err := c.rt.Policy.ValidateGrantWrite(c.ctx, c.tx, c.actor, grant); err != nil {
				return err
			}
		}
		gf.Offset += len(page.Items)
		if len(page.Items) == 0 || gf.Offset >= page.Total {
			return nil
		}
	}
}

func (c *request) editGroup(gid string, adding bool) (id.Group, error) {
	g, err := c.tx.GetGroup(c.ctx, c.realm.ID, gid)
	if err != nil {
		return g, err
	}
	if _, err := c.scope(g.ScopeID); err != nil {
		return g, err
	}
	if err := c.require("iam:groups.write", g.ScopeID); err != nil {
		return g, err
	}
	if !adding {
		return g, nil
	}
	// Adding a member implicitly delegates every parent group's assignments.
	err = c.walkParents(g, func(group id.Group) error {
		return c.delegate(authz.SubjectTypeGroup, group.ID)
	})
	return g, err
}

func (c *request) updateGroup() (any, error) {
	g, err := c.editGroup(c.id, false)
	if err != nil {
		return nil, err
	}
	parent := g.ParentID
	if err := c.patchGroup(&g); err != nil {
		return nil, err
	}
	if err := c.tx.UpdateGroup(c.ctx, g); err != nil {
		return nil, err
	}
	if g.ParentID != parent {
		return g, c.lastAdmin("", "")
	}
	return g, nil
}

func (c *request) deleteGroup() (any, error) {
	g, err := c.editGroup(c.id, false)
	if err != nil {
		return nil, err
	}
	c.event.ScopeID = g.ScopeID
	if err := c.tx.DeleteGroup(c.ctx, c.realm.ID, c.id); err != nil {
		return nil, err
	}
	return nil, c.lastAdmin("", "")
}

func (c *request) listGroupMembers() (any, error) {
	g, err := c.tx.GetGroup(c.ctx, c.realm.ID, c.id)
	if err != nil {
		return nil, err
	}
	if err := c.at(g.ScopeID); err != nil {
		return nil, err
	}
	if err := c.require("iam:accounts.read", c.realm.RootScopeID); err != nil {
		return nil, err
	}
	ids, err := c.tx.ListGroupMemberIDs(c.ctx, c.realm.ID, c.id)
	if err != nil {
		return nil, err
	}
	qLower := strings.ToLower(strings.TrimSpace(c.query.Get("q")))
	out := make([]accountView, 0, len(ids))
	for _, key := range ids {
		a, err := c.tx.GetAccount(c.ctx, c.realm.ID, key)
		if err != nil {
			return nil, err
		}
		if qLower != "" {
			hay := strings.ToLower(strings.Join([]string{a.ID, a.Email, a.Username, a.DisplayName}, " "))
			if !strings.Contains(hay, qLower) {
				continue
			}
		}
		v, err := c.accountView(a)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return slicePage(c, out), nil
}

func (c *request) changeMembers() (any, error) {
	var in struct {
		IDs []string `json:"account_ids"`
	}
	if err := c.decode(&in); err != nil || len(in.IDs) == 0 {
		return nil, domain.ErrInvalid
	}
	adding := c.r.Method == http.MethodPost
	g, err := c.editGroup(c.id, adding)
	if err != nil {
		return nil, err
	}
	c.event.ScopeID = g.ScopeID
	for _, key := range in.IDs {
		if _, err := c.tx.GetAccount(c.ctx, c.realm.ID, key); err != nil {
			return nil, err
		}
		if adding {
			err = c.tx.AddGroupMember(c.ctx, c.realm.ID, c.id, key)
		} else {
			err = c.tx.RemoveGroupMember(c.ctx, c.realm.ID, c.id, key)
		}
		if err != nil {
			return nil, err
		}
	}
	if !adding {
		return nil, c.lastAdmin("", "")
	}
	return nil, nil
}
