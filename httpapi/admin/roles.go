package admin

import (
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/pagex"
)

type roleInput struct {
	ID           string                  `json:"id"`
	Name         *string                 `json:"name"`
	Description  *string                 `json:"description"`
	ScopeID      string                  `json:"scope_id"`
	Rules        map[string]authz.Effect `json:"rules"`
	InheritsFrom *string                 `json:"inherits_from"`
	Kinds        []authz.ScopeKind       `json:"allowed_scope_kinds"`
	Condition    *string                 `json:"condition"`
}

type roleView struct {
	authz.PolicyRole
	Condition    string `json:"condition,omitempty"`
	BindingCount int    `json:"binding_count"`
}

func (c *request) roleView(r authz.PolicyRole) (roleView, error) {
	p, err := c.tx.PageBindings(c.ctx, store.BindingFilter{RealmID: c.realm.ID, RoleID: r.ID, Limit: 1})
	if err != nil {
		return roleView{}, err
	}
	return roleView{PolicyRole: r, Condition: r.ConditionJSON, BindingCount: p.Total}, nil
}

func (c *request) listRoles() (any, error) {
	roles, err := c.tx.ListRoles(c.ctx, store.RoleFilter{RealmID: c.realm.ID, IncludeShared: true, SystemRealmOnly: &c.realm.System})
	if err != nil {
		return nil, err
	}
	out := make([]roleView, 0, len(roles))
	for _, r := range roles {
		v, err := c.roleView(r)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return pagex.NewPage(out), nil
}

func (c *request) roleDraft(key string, in roleInput) (authz.PolicyRole, error) {
	var r authz.PolicyRole
	var err error
	if key != "" {
		r, err = c.tx.GetRole(c.ctx, key)
		if err != nil {
			return r, err
		}
		if r.RealmID != c.realm.ID || in.ScopeID != "" && in.ScopeID != r.ScopeID {
			return r, iam.ErrForbidden
		}
	} else {
		key, err = cryptox.RandomID("role")
		if err != nil {
			return r, err
		}
		r = authz.PolicyRole{ID: key, RealmID: c.realm.ID, SystemRealmOnly: c.realm.System, ScopeID: in.ScopeID, CreatedAt: c.now}
	}
	if in.Name != nil {
		r.Name = strings.TrimSpace(*in.Name)
	}
	if in.Description != nil {
		r.Description = *in.Description
	}
	if in.Rules != nil {
		for _, effect := range in.Rules {
			if !effect.Valid() {
				return r, domain.ErrInvalid
			}
		}
		r.Rules = in.Rules
	}
	if in.InheritsFrom != nil {
		r.InheritsFrom = *in.InheritsFrom
	}
	if in.Kinds != nil {
		r.AllowedScopeKinds = in.Kinds
	}
	if in.Condition != nil {
		r.ConditionJSON = *in.Condition
	}
	if !enabled(c.cfg.Features.AllowConditions) && strings.TrimSpace(r.ConditionJSON) != "" {
		return r, iam.ErrForbidden
	}
	if r.Name == "" || r.Rules == nil || r.ScopeID == "" {
		return r, domain.ErrInvalid
	}
	r.UpdatedAt = c.now
	if err := c.at(r.ScopeID); err != nil {
		return r, err
	}
	return r, c.rt.Policy.ValidateRoleWrite(c.ctx, c.tx, c.actor, r)
}

func (c *request) saveRole() (any, error) {
	var in roleInput
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.ID != "" && in.ID != c.id {
		return nil, domain.ErrInvalid
	}
	r, err := c.roleDraft(c.id, in)
	if err != nil {
		return nil, err
	}
	if err := c.tx.UpsertRole(c.ctx, r); err != nil {
		return nil, err
	}
	c.event.ResourceID = r.ID
	return c.roleView(r)
}

func (c *request) deleteRole() (any, error) {
	r, err := c.tx.GetRole(c.ctx, c.id)
	if err != nil {
		return nil, err
	}
	if r.BuiltIn || r.RealmID != c.realm.ID {
		return nil, iam.ErrForbidden
	}
	if err := c.at(r.ScopeID); err != nil {
		return nil, err
	}
	return nil, c.tx.DeleteRole(c.ctx, c.id)
}

func (c *request) dryRunRole() (any, error) {
	var in struct {
		Role roleInput `json:"role"`
		Max  int       `json:"max_samples"`
	}
	if err := c.decode(&in); err != nil || in.Max < 0 || in.Max > 200 {
		return nil, domain.ErrInvalid
	}
	r, err := c.roleDraft(in.Role.ID, in.Role)
	if err != nil {
		return nil, err
	}
	report, err := c.rt.Policy.DryRunRoleReportOnSnapshot(c.ctx, c.tx, r, in.Max)
	if err != nil {
		return nil, err
	}
	impacts := []map[string]string{}
	accounts := map[string]bool{}
	for _, impact := range report.Impacts {
		accounts[impact.AccountID] = true
		add := func(perm, before, after string) {
			impacts = append(impacts, map[string]string{"account_id": impact.AccountID, "scope_id": impact.ScopeID, "permission": perm, "before": before, "after": after})
		}
		for _, p := range impact.Gained {
			add(p, "DENY", "ALLOW")
		}
		for _, p := range impact.Lost {
			add(p, "ALLOW", "DENY")
		}
	}
	return map[string]any{"impacts": impacts, "affected_accounts": len(accounts), "truncated": report.Truncated, "sampled_count": report.SampledCount}, nil
}

func (c *request) listPermissionTree() (any, error) {
	return pagex.NewPage(c.rt.Policy.Registry().Tree(c.realm.System)), nil
}

func (c *request) simulation(accountID, scopeID string) (authz.PolicyRequest, error) {
	if accountID == "" || scopeID == "" {
		return authz.PolicyRequest{}, domain.ErrInvalid
	}
	if err := c.at(scopeID); err != nil {
		return authz.PolicyRequest{}, err
	}
	a, err := c.tx.GetAccount(c.ctx, c.realm.ID, accountID)
	if err != nil {
		return authz.PolicyRequest{}, err
	}
	return authz.PolicyRequest{Principal: id.Principal{AccountID: a.ID, RealmID: a.RealmID, Kind: a.Kind}, Target: authz.EvalTarget{ScopeID: scopeID}}, nil
}

func (c *request) getEffectivePermissions() (any, error) {
	req, err := c.simulation(c.query.Get("account_id"), c.query.Get("scope_id"))
	if err != nil {
		return nil, err
	}
	perms := c.rt.Policy.Registry().List(c.realm.System)
	reqs := make([]authz.PolicyRequest, len(perms))
	for i, p := range perms {
		reqs[i] = req
		reqs[i].Permission = p.Code
	}
	allowed, err := c.rt.Policy.CheckManyOnSnapshot(c.ctx, c.tx, reqs)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for i, ok := range allowed {
		if ok {
			out = append(out, perms[i].Code)
		}
	}
	return map[string][]string{"permissions": out}, nil
}

func (c *request) explainPolicyDecision() (any, error) {
	var in struct {
		RealmID    string            `json:"realm_id"`
		AccountID  string            `json:"account_id"`
		ScopeID    string            `json:"scope_id"`
		Permission string            `json:"permission"`
		Type       string            `json:"resource_type"`
		ID         string            `json:"resource_id"`
		Owner      string            `json:"resource_owner_id"`
		Attrs      map[string]string `json:"resource_attributes"`
		Env        map[string]string `json:"env"`
	}
	if err := c.decode(&in); err != nil || in.Permission == "" || (in.ID == "") != (in.Type == "") {
		return nil, domain.ErrInvalid
	}
	req, err := c.simulation(in.AccountID, in.ScopeID)
	if err != nil {
		return nil, err
	}
	req.Permission = in.Permission
	req.Env = in.Env
	if in.ID != "" {
		req.Target.Resource = &authz.ResourceRef{Type: in.Type, ID: in.ID, OwnerID: in.Owner, Attributes: in.Attrs}
	}
	decisions, _, err := c.rt.Policy.EvaluateBatchOnSnapshot(c.ctx, c.tx, []authz.PolicyRequest{req})
	if err != nil {
		return nil, err
	}
	return decisions[0], nil
}
