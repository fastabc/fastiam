package admin

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
)

func (c *request) listBindings() (any, error) {
	q := c.query
	f := store.BindingFilter{
		RealmID: c.realm.ID, ScopeID: q.Get("scope_id"), SubjectType: authz.SubjectType(q.Get("subject_type")),
		SubjectID: q.Get("subject_id"), RoleID: q.Get("role_id"), Limit: c.page.Limit, Offset: c.page.Offset,
	}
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
	qLower := strings.ToLower(strings.TrimSpace(q.Get("q")))
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if statusFilter != "" && !slices.Contains([]string{"active", "expired", "expiring"}, statusFilter) {
		return nil, invalidField("status", "must be active, expired, or expiring")
	}
	expiringDays := 0
	if rawDays := strings.TrimSpace(q.Get("expiring_within_days")); rawDays != "" {
		d, err := strconv.Atoi(rawDays)
		if err != nil || d <= 0 || d > 3650 {
			return nil, invalidField("expiring_within_days", "must be a positive integer")
		}
		expiringDays = d
	}
	includeExpired, err := parseBoolParam(q, "include_expired")
	if err != nil {
		return nil, err
	}
	hasSort := q.Get("sort") != "" || q.Get("sort_by") != "" || q.Get("sort_dir") != ""
	sortBy, sortDir, err := parseSort(q, "created_at", "desc", "created_at", "expires_at", "role_name", "subject_name")
	if err != nil {
		return nil, err
	}

	groups, err := c.inheritedGroups()
	if err != nil {
		return nil, err
	}
	enricher := newAssignmentEnricher(c)
	needsDerived := groups != nil || f.ScopeIDs != nil || qLower != "" || statusFilter != "" || expiringDays > 0 || (includeExpired != nil && !*includeExpired) || hasSort
	if !needsDerived {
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
		out.NextCursor = c.setNextCursor(out.Total, out.Offset, len(out.Items))
		return out, nil
	}

	if groups != nil {
		f.SubjectID = ""
		f.SubjectType = ""
	}
	var matched []bindingView
	for offset, scanned := 0, 0; scanned < maxFilterScanRows; {
		f.Limit, f.Offset = 200, offset
		page, err := c.tx.PageBindings(c.ctx, f)
		if err != nil {
			return nil, err
		}
		for _, b := range page.Items {
			scanned++
			parent := f.ScopeIDs != nil && b.ScopeID != q.Get("scope_id")
			via := b.SubjectType == authz.SubjectTypeGroup && groups[b.SubjectID]
			match := groups == nil || via || b.SubjectType == authz.SubjectTypeAccount && b.SubjectID == q.Get("subject_id")
			if !match || (parent && !b.Inheritable) {
				continue
			}
			isExpired := b.ExpiresAt != nil && !b.ExpiresAt.After(c.now)
			if includeExpired != nil && !*includeExpired && isExpired {
				continue
			}
			if statusFilter == "active" && isExpired {
				continue
			}
			if statusFilter == "expired" && !isExpired {
				continue
			}
			if statusFilter == "expiring" {
				horizon := c.now.Add(7 * 24 * time.Hour)
				if b.ExpiresAt == nil || isExpired || b.ExpiresAt.After(horizon) {
					continue
				}
			}
			if expiringDays > 0 {
				horizon := c.now.Add(time.Duration(expiringDays) * 24 * time.Hour)
				if b.ExpiresAt == nil || isExpired || b.ExpiresAt.After(horizon) {
					continue
				}
			}
			v, err := enricher.wrapBinding(b, parent, via)
			if err != nil {
				return nil, err
			}
			if qLower != "" {
				hay := strings.ToLower(strings.Join([]string{
					v.ID, v.SubjectID, v.SubjectName, v.SubjectUsername, v.SubjectEmail,
					v.RoleID, v.RoleName, v.ScopeID, v.ScopeName, v.Reason,
				}, " "))
				if !strings.Contains(hay, qLower) {
					continue
				}
			}
			matched = append(matched, v)
		}
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Total {
			break
		}
	}
	if hasSort {
		slices.SortFunc(matched, func(a, b bindingView) int {
			var cmp int
			switch sortBy {
			case "role_name":
				cmp = strings.Compare(strings.ToLower(a.RoleName), strings.ToLower(b.RoleName))
			case "subject_name":
				cmp = strings.Compare(strings.ToLower(a.SubjectName), strings.ToLower(b.SubjectName))
			case "expires_at":
				var at, bt time.Time
				if a.ExpiresAt != nil {
					at = *a.ExpiresAt
				}
				if b.ExpiresAt != nil {
					bt = *b.ExpiresAt
				}
				cmp = at.Compare(bt)
			default:
				cmp = a.CreatedAt.Compare(b.CreatedAt)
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
	return slicePage(c, matched), nil
}

func (c *request) listGrants() (any, error) {
	q := c.query
	f := store.GrantFilter{
		RealmID: c.realm.ID, ScopeID: q.Get("scope_id"), SubjectType: authz.SubjectType(q.Get("subject_type")),
		SubjectID: q.Get("subject_id"), ResourceType: strings.TrimSpace(q.Get("resource_type")),
		Action: strings.TrimSpace(q.Get("action")), Limit: c.page.Limit, Offset: c.page.Offset,
	}
	if f.ScopeID != "" {
		if err := c.at(f.ScopeID); err != nil {
			return nil, err
		}
	}
	effectFilter := authz.Effect(strings.ToUpper(strings.TrimSpace(q.Get("effect"))))
	if effectFilter != "" && !effectFilter.Valid() {
		return nil, invalidField("effect", "must be ALLOW or DENY")
	}
	qLower := strings.ToLower(strings.TrimSpace(q.Get("q")))
	hasSort := q.Get("sort") != "" || q.Get("sort_by") != "" || q.Get("sort_dir") != ""
	sortBy, sortDir, err := parseSort(q, "created_at", "desc", "created_at", "resource_type", "action")
	if err != nil {
		return nil, err
	}

	groups, err := c.inheritedGroups()
	if err != nil {
		return nil, err
	}
	enricher := newAssignmentEnricher(c)
	if groups == nil && effectFilter == "" && qLower == "" && !hasSort {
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
		out.NextCursor = c.setNextCursor(out.Total, out.Offset, len(out.Items))
		return out, nil
	}
	if groups != nil {
		f.SubjectID = ""
		f.SubjectType = ""
	}
	var matched []grantView
	for offset, scanned := 0, 0; scanned < maxFilterScanRows; {
		f.Limit, f.Offset = 200, offset
		page, err := c.tx.PageGrants(c.ctx, f)
		if err != nil {
			return nil, err
		}
		for _, g := range page.Items {
			scanned++
			via := g.SubjectType == authz.SubjectTypeGroup && groups[g.SubjectID]
			match := groups == nil || via || g.SubjectType == authz.SubjectTypeAccount && g.SubjectID == q.Get("subject_id")
			if !match {
				continue
			}
			if effectFilter != "" && authz.Effect(strings.ToUpper(string(g.Effect))) != effectFilter {
				continue
			}
			v, err := enricher.wrapGrant(g, via)
			if err != nil {
				return nil, err
			}
			if qLower != "" {
				hay := strings.ToLower(strings.Join([]string{
					v.ID, v.SubjectID, v.SubjectName, v.SubjectUsername, v.SubjectEmail,
					v.ScopeID, v.ScopeName, v.ResourceType, v.ResourceID, v.Action, v.Reason,
				}, " "))
				if !strings.Contains(hay, qLower) {
					continue
				}
			}
			matched = append(matched, v)
		}
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Total {
			break
		}
	}
	if hasSort {
		slices.SortFunc(matched, func(a, b grantView) int {
			var cmp int
			switch sortBy {
			case "resource_type":
				cmp = strings.Compare(strings.ToLower(a.ResourceType), strings.ToLower(b.ResourceType))
			case "action":
				cmp = strings.Compare(strings.ToLower(a.Action), strings.ToLower(b.Action))
			default:
				cmp = a.CreatedAt.Compare(b.CreatedAt)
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
	return slicePage(c, matched), nil
}
