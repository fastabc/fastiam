package admin

import (
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/pagex"
)

type assignment struct {
	Scope     string            `json:"scope_id"`
	Type      authz.SubjectType `json:"subject_type"`
	Subject   string            `json:"subject_id"`
	Expires   *time.Time        `json:"expires_at"`
	Reason    string            `json:"reason"`
	Condition string            `json:"condition"`
}

func (c *request) validateAssignment(a assignment) error {
	// The engine evaluates ABAC on roles. Never drop a condition and turn a
	// conditional assignment into an unconditional permission.
	if a.Condition != "" || a.Scope == "" || a.Subject == "" || !a.Type.Valid() || a.Expires != nil && !a.Expires.After(c.now) {
		return domain.ErrInvalid
	}
	if err := c.at(a.Scope); err != nil {
		return err
	}
	if a.Type == authz.SubjectTypeGroup {
		if !enabled(c.cfg.Features.AllowGroups) {
			return iam.ErrForbidden
		}
		if _, err := c.tx.GetGroup(c.ctx, c.realm.ID, a.Subject); err != nil {
			return err
		}
	} else if _, err := c.tx.GetAccount(c.ctx, c.realm.ID, a.Subject); err != nil {
		return err
	}
	if raw := c.query.Get("expected_policy_version"); c.query.Has("expected_policy_version") {
		want, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || want < 1 {
			return domain.ErrInvalid
		}
		base, ok := c.tx.(policy.SnapshotBaseVersionProvider)
		if !c.write || !ok || base.PolicySnapshotBaseVersion() != want {
			return domain.ErrConflict
		}
	}
	return nil
}

func (c *request) preview(scopeID string, inherit bool) (any, error) {
	v, err := c.tx.PolicyVersion(c.ctx)
	if err != nil {
		return nil, err
	}
	count := 0
	if inherit {
		n, err := c.scope(scopeID)
		if err != nil {
			return nil, err
		}
		nodes, err := c.tx.ListScopeNodes(c.ctx, store.ScopeFilter{RootPath: n.Path})
		if err != nil {
			return nil, err
		}
		for _, node := range nodes {
			if node.ID != n.ID {
				count++
			}
		}
	}
	return map[string]any{"policy_version": strconv.FormatInt(v, 10), "descendant_count": count, "warnings": []string{}}, nil
}

func (c *request) binding() (any, error) {
	var in struct {
		assignment
		Role        string `json:"role_id"`
		Inheritable bool   `json:"inheritable"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if err := c.validateAssignment(in.assignment); err != nil {
		return nil, err
	}
	b := authz.PolicyBinding{RealmID: c.realm.ID, ScopeID: in.Scope, SubjectID: in.Subject, SubjectType: in.Type,
		RoleID: in.Role, Inheritable: in.Inheritable, Reason: in.Reason, ExpiresAt: in.Expires, CreatedAt: c.now}
	if err := c.rt.Policy.ValidateBindingWrite(c.ctx, c.tx, c.actor, b); err != nil {
		return nil, err
	}
	if !c.write {
		return c.preview(in.Scope, in.Inheritable)
	}
	key, err := cryptox.RandomID("bnd")
	if err != nil {
		return nil, err
	}
	b.ID = key
	c.event.ResourceID = key
	return b, c.tx.CreateBinding(c.ctx, b)
}

func (c *request) grant() (any, error) {
	var in struct {
		assignment
		ResourceType string       `json:"resource_type"`
		ResourceID   string       `json:"resource_id"`
		Action       string       `json:"action"`
		Effect       authz.Effect `json:"effect"`
	}
	if err := c.decode(&in); err != nil || !in.Effect.Valid() {
		return nil, domain.ErrInvalid
	}
	if err := c.validateAssignment(in.assignment); err != nil {
		return nil, err
	}
	g := authz.ResourceGrant{RealmID: c.realm.ID, ScopeID: in.Scope, SubjectID: in.Subject, SubjectType: in.Type, ResourceType: in.ResourceType,
		ResourceID: in.ResourceID, Action: in.Action, Effect: in.Effect, Reason: in.Reason, ExpiresAt: in.Expires, CreatedAt: c.now}
	if err := c.rt.Policy.ValidateGrantWrite(c.ctx, c.tx, c.actor, g); err != nil {
		return nil, err
	}
	if !c.write {
		return c.preview(in.Scope, false)
	}
	key, err := cryptox.RandomID("grt")
	if err != nil {
		return nil, err
	}
	g.ID = key
	c.event.ResourceID = key
	return g, c.tx.CreateGrant(c.ctx, g)
}

func (c *request) deleteBinding() (any, error) {
	b, err := c.tx.GetBinding(c.ctx, c.id)
	if err != nil {
		return nil, err
	}
	if b.RealmID != c.realm.ID {
		return nil, iam.ErrForbidden
	}
	if err := c.at(b.ScopeID); err != nil {
		return nil, err
	}
	if err := c.lastAdmin("", b.ID); err != nil {
		return nil, err
	}
	return nil, c.tx.DeleteBinding(c.ctx, b.ID)
}

func (c *request) deleteGrant() (any, error) {
	g, err := c.tx.GetGrant(c.ctx, c.id)
	if err != nil {
		return nil, err
	}
	if g.RealmID != c.realm.ID {
		return nil, iam.ErrForbidden
	}
	if err := c.at(g.ScopeID); err != nil {
		return nil, err
	}
	return nil, c.tx.DeleteGrant(c.ctx, g.ID)
}

// filterPage applies derived predicates before pagination, retaining only
// the requested window while bounding total backend rows scanned.
func filterPage[T, U any](c *request, load func(offset int) (pagex.Page[T], error), project func(T) (U, bool, error)) (pagex.Page[U], error) {
	out := pagex.Page[U]{Items: []U{}, Offset: c.page.Offset, Limit: c.page.Limit}
	scanned := 0
	for offset := 0; scanned < maxFilterScanRows; {
		if err := c.ctx.Err(); err != nil {
			return out, err
		}
		page, err := load(offset)
		if err != nil {
			return out, err
		}
		for _, item := range page.Items {
			if err := c.ctx.Err(); err != nil {
				return out, err
			}
			scanned++
			v, ok, err := project(item)
			if err != nil {
				return out, err
			}
			if ok {
				if out.Total >= out.Offset && len(out.Items) < out.Limit {
					out.Items = append(out.Items, v)
				}
				out.Total++
			}
			if scanned >= maxFilterScanRows {
				break
			}
		}
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Total {
			return out, nil
		}
	}
	return out, nil
}

func (c *request) inheritedGroups() (map[string]bool, error) {
	key := c.query.Get("subject_id")
	if key == "" || c.query.Get("include_inherited_subjects") != "true" || c.query.Get("subject_type") != "account" {
		return nil, nil
	}
	groups, err := c.tx.ListGroups(c.ctx, store.GroupFilter{RealmID: c.realm.ID})
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, g := range groups {
		if slices.Contains(g.MemberIDs, key) {
			if err := c.walkParents(g, func(p id.Group) error { out[p.ID] = true; return nil }); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

type assignmentEnricher struct {
	c        *request
	accounts map[string]*id.Account
	groups   map[string]*id.Group
	roles    map[string]*authz.PolicyRole
	scopes   map[string]*authz.ScopeNode
}

func newAssignmentEnricher(c *request) *assignmentEnricher {
	return &assignmentEnricher{
		c:        c,
		accounts: make(map[string]*id.Account),
		groups:   make(map[string]*id.Group),
		roles:    make(map[string]*authz.PolicyRole),
		scopes:   make(map[string]*authz.ScopeNode),
	}
}

func (e *assignmentEnricher) subjectMeta(st authz.SubjectType, sid string) (name, username, email string, err error) {
	switch st {
	case authz.SubjectTypeAccount:
		acc, lookupErr := e.c.lookupAccount(e.accounts, sid, false)
		if lookupErr != nil {
			return "", "", "", lookupErr
		}
		if acc != nil {
			username = acc.Username
			email = acc.Email
			name = accountDisplayName(acc)
		}
	case authz.SubjectTypeGroup:
		grp, seen := e.groups[sid]
		if !seen {
			found, lookupErr := e.c.tx.GetGroup(e.c.ctx, e.c.realm.ID, sid)
			if lookupErr == nil {
				cp := found
				grp = &cp
			} else if !errors.Is(lookupErr, domain.ErrNotFound) {
				return "", "", "", lookupErr
			}
			e.groups[sid] = grp
		}
		if grp != nil {
			name = grp.Name
		}
	}
	return name, username, email, nil
}

func (e *assignmentEnricher) roleName(rid string) (string, error) {
	role, seen := e.roles[rid]
	if !seen {
		found, err := e.c.tx.GetRole(e.c.ctx, rid)
		if err == nil {
			cp := found
			role = &cp
		} else if !errors.Is(err, domain.ErrNotFound) {
			return "", err
		}
		e.roles[rid] = role
	}
	if role != nil {
		return role.Name, nil
	}
	return "", nil
}

func (e *assignmentEnricher) scopeName(sid string) (string, error) {
	sc, seen := e.scopes[sid]
	if !seen {
		found, err := e.c.scope(sid)
		if err == nil {
			cp := found
			sc = &cp
		} else if !errors.Is(err, domain.ErrNotFound) && !errors.Is(err, iam.ErrForbidden) {
			return "", err
		}
		e.scopes[sid] = sc
	}
	if sc != nil {
		return sc.Name, nil
	}
	return "", nil
}

type bindingView struct {
	authz.PolicyBinding
	SubjectName      string `json:"subject_name,omitempty"`
	SubjectUsername  string `json:"subject_username,omitempty"`
	SubjectEmail     string `json:"subject_email,omitempty"`
	RoleName         string `json:"role_name,omitempty"`
	ScopeName        string `json:"scope_name,omitempty"`
	InheritedScope   bool   `json:"inherited_scope,omitempty"`
	InheritedSubject bool   `json:"inherited_subject,omitempty"`
}

func (e *assignmentEnricher) wrapBinding(b authz.PolicyBinding, inheritedScope, inheritedSubject bool) (bindingView, error) {
	sName, sUser, sEmail, err := e.subjectMeta(b.SubjectType, b.SubjectID)
	if err != nil {
		return bindingView{}, err
	}
	rName, err := e.roleName(b.RoleID)
	if err != nil {
		return bindingView{}, err
	}
	scName, err := e.scopeName(b.ScopeID)
	if err != nil {
		return bindingView{}, err
	}
	return bindingView{
		PolicyBinding:    b,
		SubjectName:      sName,
		SubjectUsername:  sUser,
		SubjectEmail:     sEmail,
		RoleName:         rName,
		ScopeName:        scName,
		InheritedScope:   inheritedScope,
		InheritedSubject: inheritedSubject,
	}, nil
}

func (c *request) listBindings() (any, error) {
	q := c.query
	f := store.BindingFilter{RealmID: c.realm.ID, ScopeID: q.Get("scope_id"), SubjectType: authz.SubjectType(q.Get("subject_type")),
		SubjectID: q.Get("subject_id"), RoleID: q.Get("role_id"), Limit: c.page.Limit, Offset: c.page.Offset}
	if f.ScopeID != "" {
		if err := c.at(f.ScopeID); err != nil {
			return nil, err
		}
		if q.Get("include_ancestors") == "true" {
			n, err := c.scope(f.ScopeID)
			if err != nil {
				return nil, err
			}
			ids := n.AncestorIDs()
			f.ScopeIDs = ids[slices.Index(ids, c.realm.RootScopeID):]
			f.ScopeID = ""
		}
	}
	groups, err := c.inheritedGroups()
	if err != nil {
		return nil, err
	}
	enricher := newAssignmentEnricher(c)
	if groups == nil && f.ScopeIDs == nil {
		page, err := c.tx.PageBindings(c.ctx, f)
		if err != nil {
			return nil, err
		}
		out := pagex.Page[bindingView]{Total: page.Total, Items: make([]bindingView, 0, len(page.Items)), Limit: page.Limit, Offset: page.Offset}
		for _, b := range page.Items {
			v, err := enricher.wrapBinding(b, false, false)
			if err != nil {
				return nil, err
			}
			out.Items = append(out.Items, v)
		}
		return out, nil
	}
	if groups != nil {
		f.SubjectID = ""
		f.SubjectType = ""
	}
	return filterPage(c, func(offset int) (pagex.Page[authz.PolicyBinding], error) {
		f.Limit, f.Offset = 200, offset
		return c.tx.PageBindings(c.ctx, f)
	}, func(b authz.PolicyBinding) (bindingView, bool, error) {
		parent := f.ScopeIDs != nil && b.ScopeID != q.Get("scope_id")
		via := b.SubjectType == authz.SubjectTypeGroup && groups[b.SubjectID]
		match := groups == nil || via || b.SubjectType == authz.SubjectTypeAccount && b.SubjectID == q.Get("subject_id")
		if !match || (parent && !b.Inheritable) {
			return bindingView{}, false, nil
		}
		v, err := enricher.wrapBinding(b, parent, via)
		return v, true, err
	})
}

type grantView struct {
	authz.ResourceGrant
	SubjectName      string `json:"subject_name,omitempty"`
	SubjectUsername  string `json:"subject_username,omitempty"`
	SubjectEmail     string `json:"subject_email,omitempty"`
	ScopeName        string `json:"scope_name,omitempty"`
	InheritedSubject bool   `json:"inherited_subject,omitempty"`
}

func (e *assignmentEnricher) wrapGrant(g authz.ResourceGrant, inheritedSubject bool) (grantView, error) {
	sName, sUser, sEmail, err := e.subjectMeta(g.SubjectType, g.SubjectID)
	if err != nil {
		return grantView{}, err
	}
	scName, err := e.scopeName(g.ScopeID)
	if err != nil {
		return grantView{}, err
	}
	return grantView{
		ResourceGrant:    g,
		SubjectName:      sName,
		SubjectUsername:  sUser,
		SubjectEmail:     sEmail,
		ScopeName:        scName,
		InheritedSubject: inheritedSubject,
	}, nil
}

func (c *request) listGrants() (any, error) {
	q := c.query
	f := store.GrantFilter{RealmID: c.realm.ID, ScopeID: q.Get("scope_id"), SubjectType: authz.SubjectType(q.Get("subject_type")),
		SubjectID: q.Get("subject_id"), Limit: c.page.Limit, Offset: c.page.Offset}
	if f.ScopeID != "" {
		if err := c.at(f.ScopeID); err != nil {
			return nil, err
		}
	}
	groups, err := c.inheritedGroups()
	if err != nil {
		return nil, err
	}
	enricher := newAssignmentEnricher(c)
	if groups == nil {
		page, err := c.tx.PageGrants(c.ctx, f)
		if err != nil {
			return nil, err
		}
		out := pagex.Page[grantView]{Total: page.Total, Items: make([]grantView, 0, len(page.Items)), Limit: page.Limit, Offset: page.Offset}
		for _, g := range page.Items {
			v, err := enricher.wrapGrant(g, false)
			if err != nil {
				return nil, err
			}
			out.Items = append(out.Items, v)
		}
		return out, nil
	}
	f.SubjectID = ""
	f.SubjectType = ""
	return filterPage(c, func(offset int) (pagex.Page[authz.ResourceGrant], error) {
		f.Limit, f.Offset = 200, offset
		return c.tx.PageGrants(c.ctx, f)
	}, func(g authz.ResourceGrant) (grantView, bool, error) {
		via := g.SubjectType == authz.SubjectTypeGroup && groups[g.SubjectID]
		match := via || g.SubjectType == authz.SubjectTypeAccount && g.SubjectID == q.Get("subject_id")
		if !match {
			return grantView{}, false, nil
		}
		v, err := enricher.wrapGrant(g, via)
		return v, true, err
	})
}
