package admin

import (
	"slices"
	"strings"
	"time"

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
	ID                string                  `json:"id"`
	RealmID           string                  `json:"realm_id,omitempty"`
	ScopeID           string                  `json:"scope_id"`
	SystemRealmOnly   bool                    `json:"system_realm_only"`
	AllowedScopeKinds []authz.ScopeKind       `json:"allowed_scope_kinds,omitempty"`
	Name              string                  `json:"name"`
	Description       string                  `json:"description,omitempty"`
	BuiltIn           bool                    `json:"built_in"`
	InheritsFrom      string                  `json:"inherits_from,omitempty"`
	Rules             map[string]authz.Effect `json:"rules"`
	Condition         string                  `json:"condition,omitempty"`
	BindingCount      int                     `json:"binding_count"`
	CreatedAt         time.Time               `json:"created_at"`
	UpdatedAt         time.Time               `json:"updated_at"`
}

func makeRoleView(r authz.PolicyRole, bindingCount int) roleView {
	return roleView{
		ID: r.ID, RealmID: r.RealmID, ScopeID: r.ScopeID, SystemRealmOnly: r.SystemRealmOnly,
		AllowedScopeKinds: r.AllowedScopeKinds, Name: r.Name, Description: r.Description,
		BuiltIn: r.BuiltIn, InheritsFrom: r.InheritsFrom, Rules: r.Rules,
		Condition: r.ConditionJSON, BindingCount: bindingCount, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

func (c *request) roleView(r authz.PolicyRole) (roleView, error) {
	p, err := c.tx.PageBindings(c.ctx, store.BindingFilter{RealmID: c.realm.ID, RoleID: r.ID, Limit: 1})
	if err != nil {
		return roleView{}, err
	}
	return makeRoleView(r, p.Total), nil
}

func (c *request) listRoles() (any, error) {
	qLower := strings.ToLower(strings.TrimSpace(c.query.Get("q")))
	builtInFilter, err := parseBoolParam(c.query, "built_in")
	if err != nil {
		return nil, err
	}
	scopeID := strings.TrimSpace(c.query.Get("scope_id"))
	sortBy, sortDir, err := parseSort(c.query, "name", "asc", "name", "binding_count", "created_at")
	if err != nil {
		return nil, err
	}
	roles, err := c.tx.ListRoles(c.ctx, store.RoleFilter{RealmID: c.realm.ID, IncludeShared: true, ScopeID: scopeID, SystemRealmOnly: &c.realm.System})
	if err != nil {
		return nil, err
	}
	// Single-pass aggregation of binding counts across the realm eliminates N+1 PageBindings calls.
	bindingCounts := make(map[string]int, len(roles))
	for offset := 0; ; {
		bp, err := c.tx.PageBindings(c.ctx, store.BindingFilter{RealmID: c.realm.ID, Limit: 200, Offset: offset})
		if err != nil {
			return nil, err
		}
		for _, b := range bp.Items {
			bindingCounts[b.RoleID]++
		}
		offset += len(bp.Items)
		if len(bp.Items) == 0 || offset >= bp.Total {
			break
		}
	}
	out := make([]roleView, 0, len(roles))
	for _, r := range roles {
		if builtInFilter != nil && r.BuiltIn != *builtInFilter {
			continue
		}
		if qLower != "" {
			hay := strings.ToLower(strings.Join([]string{r.ID, r.Name, r.Description}, " "))
			if !strings.Contains(hay, qLower) {
				continue
			}
		}
		out = append(out, makeRoleView(r, bindingCounts[r.ID]))
	}
	if c.query.Get("sort") != "" || c.query.Get("sort_by") != "" || c.query.Get("sort_dir") != "" {
		slices.SortFunc(out, func(a, b roleView) int {
			var cmp int
			switch sortBy {
			case "binding_count":
				cmp = a.BindingCount - b.BindingCount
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
	enricher := newAssignmentEnricher(c)
	type affectedAccountSample struct {
		ID          string `json:"id"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
	}
	impacts := []map[string]string{}
	accounts := map[string]bool{}
	samples := []affectedAccountSample{}
	for _, impact := range report.Impacts {
		accName, _, accEmail, err := enricher.subjectMeta(authz.SubjectTypeAccount, impact.AccountID)
		if err != nil {
			return nil, err
		}
		scName, err := enricher.scopeName(impact.ScopeID)
		if err != nil {
			return nil, err
		}
		if !accounts[impact.AccountID] {
			accounts[impact.AccountID] = true
			samples = append(samples, affectedAccountSample{ID: impact.AccountID, Email: accEmail, DisplayName: accName})
		}
		add := func(perm, before, after string) {
			row := map[string]string{
				"account_id": impact.AccountID,
				"scope_id":   impact.ScopeID,
				"permission": perm,
				"before":     before,
				"after":      after,
			}
			if accName != "" {
				row["account_name"] = accName
			}
			if accEmail != "" {
				row["account_email"] = accEmail
			}
			if scName != "" {
				row["scope_name"] = scName
			}
			impacts = append(impacts, row)
		}
		for _, p := range impact.Gained {
			add(p, "DENY", "ALLOW")
		}
		for _, p := range impact.Lost {
			add(p, "ALLOW", "DENY")
		}
	}
	return map[string]any{
		"impacts":                  impacts,
		"affected_accounts":        len(accounts),
		"affected_accounts_count":  len(accounts),
		"sample_affected_accounts": samples,
		"truncated":                report.Truncated,
		"sampled_count":            report.SampledCount,
	}, nil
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
	report, err := c.rt.Policy.EffectiveAttributionOnSnapshot(c.ctx, c.tx, req, perms)
	if err != nil {
		return nil, err
	}
	enricher := newAssignmentEnricher(c)
	for i := range report.Entries {
		for j := range report.Entries[i].Sources {
			src := &report.Entries[i].Sources[j]
			if sName, _, _, err := enricher.subjectMeta(src.SubjectType, src.SubjectID); err == nil && sName != "" {
				src.SubjectName = sName
			}
		}
	}
	return report, nil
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
