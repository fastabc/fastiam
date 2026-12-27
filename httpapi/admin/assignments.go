package admin

import (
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
// the requested window while counting matches across backend pages.
func filterPage[T, U any](c *request, load func(offset int) (domain.Page[T], error), project func(T) (U, bool)) (domain.Page[U], error) {
	out := domain.Page[U]{Items: []U{}, Offset: c.page.Offset, Limit: c.page.Limit}
	for offset := 0; ; {
		page, err := load(offset)
		if err != nil {
			return out, err
		}
		for _, item := range page.Items {
			v, ok := project(item)
			if !ok {
				continue
			}
			if out.Total >= out.Offset && len(out.Items) < out.Limit {
				out.Items = append(out.Items, v)
			}
			out.Total++
		}
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Total {
			return out, nil
		}
	}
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

func (e *assignmentEnricher) subjectMeta(st authz.SubjectType, sid string) (name, username, email string) {
	switch st {
	case authz.SubjectTypeAccount:
		acc, seen := e.accounts[sid]
		if !seen {
			if found, err := e.c.tx.GetAccount(e.c.ctx, e.c.realm.ID, sid); err == nil {
				cp := found
				acc = &cp
			}
			e.accounts[sid] = acc
		}
		if acc != nil {
			username = acc.Username
			email = acc.Email
			switch {
			case acc.DisplayName != "":
				name = acc.DisplayName
			case acc.Username != "":
				name = acc.Username
			default:
				name = acc.Email
			}
		}
	case authz.SubjectTypeGroup:
		grp, seen := e.groups[sid]
		if !seen {
			if found, err := e.c.tx.GetGroup(e.c.ctx, e.c.realm.ID, sid); err == nil {
				cp := found
				grp = &cp
			}
			e.groups[sid] = grp
		}
		if grp != nil {
			name = grp.Name
		}
	}
	return name, username, email
}

func (e *assignmentEnricher) roleName(rid string) string {
	role, seen := e.roles[rid]
	if !seen {
		if found, err := e.c.tx.GetRole(e.c.ctx, rid); err == nil {
			cp := found
			role = &cp
		}
		e.roles[rid] = role
	}
	if role != nil {
		return role.Name
	}
	return ""
}

func (e *assignmentEnricher) scopeName(sid string) string {
	sc, seen := e.scopes[sid]
	if !seen {
		if found, err := e.c.scope(sid); err == nil {
			cp := found
			sc = &cp
		}
		e.scopes[sid] = sc
	}
	if sc != nil {
		return sc.Name
	}
	return ""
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

func (e *assignmentEnricher) wrapBinding(b authz.PolicyBinding, inheritedScope, inheritedSubject bool) bindingView {
	sName, sUser, sEmail := e.subjectMeta(b.SubjectType, b.SubjectID)
	return bindingView{
		PolicyBinding:    b,
		SubjectName:      sName,
		SubjectUsername:  sUser,
		SubjectEmail:     sEmail,
		RoleName:         e.roleName(b.RoleID),
		ScopeName:        e.scopeName(b.ScopeID),
		InheritedScope:   inheritedScope,
		InheritedSubject: inheritedSubject,
	}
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
		out := domain.Page[bindingView]{Total: page.Total, Items: make([]bindingView, 0, len(page.Items)), Limit: page.Limit, Offset: page.Offset}
		for _, b := range page.Items {
			out.Items = append(out.Items, enricher.wrapBinding(b, false, false))
		}
		return out, nil
	}
	if groups != nil {
		f.SubjectID = ""
		f.SubjectType = ""
	}
	return filterPage(c, func(offset int) (domain.Page[authz.PolicyBinding], error) {
		f.Limit, f.Offset = 200, offset
		return c.tx.PageBindings(c.ctx, f)
	}, func(b authz.PolicyBinding) (bindingView, bool) {
		parent := f.ScopeIDs != nil && b.ScopeID != q.Get("scope_id")
		via := b.SubjectType == authz.SubjectTypeGroup && groups[b.SubjectID]
		match := groups == nil || via || b.SubjectType == authz.SubjectTypeAccount && b.SubjectID == q.Get("subject_id")
		if !match || (parent && !b.Inheritable) {
			return bindingView{}, false
		}
		return enricher.wrapBinding(b, parent, via), true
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

func (e *assignmentEnricher) wrapGrant(g authz.ResourceGrant, inheritedSubject bool) grantView {
	sName, sUser, sEmail := e.subjectMeta(g.SubjectType, g.SubjectID)
	return grantView{
		ResourceGrant:    g,
		SubjectName:      sName,
		SubjectUsername:  sUser,
		SubjectEmail:     sEmail,
		ScopeName:        e.scopeName(g.ScopeID),
		InheritedSubject: inheritedSubject,
	}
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
		out := domain.Page[grantView]{Total: page.Total, Items: make([]grantView, 0, len(page.Items)), Limit: page.Limit, Offset: page.Offset}
		for _, g := range page.Items {
			out.Items = append(out.Items, enricher.wrapGrant(g, false))
		}
		return out, nil
	}
	f.SubjectID = ""
	f.SubjectType = ""
	return filterPage(c, func(offset int) (domain.Page[authz.ResourceGrant], error) {
		f.Limit, f.Offset = 200, offset
		return c.tx.PageGrants(c.ctx, f)
	}, func(g authz.ResourceGrant) (grantView, bool) {
		via := g.SubjectType == authz.SubjectTypeGroup && groups[g.SubjectID]
		match := via || g.SubjectType == authz.SubjectTypeAccount && g.SubjectID == q.Get("subject_id")
		if !match {
			return grantView{}, false
		}
		return enricher.wrapGrant(g, via), true
	})
}
