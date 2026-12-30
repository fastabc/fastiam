package admin

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	da "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
)

func (c *request) activeSessions(account string) ([]id.Session, error) {
	list, err := c.tx.ListAccountSessions(c.ctx, c.realm.ID, account)
	if err != nil {
		return nil, err
	}
	idle := time.Duration(c.realm.SessionPolicy.IdleTimeoutSeconds) * time.Second
	return slices.DeleteFunc(list, func(s id.Session) bool {
		last := s.CreatedAt
		if s.LastSeenAt != nil && s.LastSeenAt.After(last) {
			last = *s.LastSeenAt
		}
		return s.RevokedAt != nil || !s.ExpiresAt.After(c.now) || idle > 0 && !last.Add(idle).After(c.now)
	}), nil
}

func (c *request) listAdminSessions() (any, error) {
	sf, err := parseSecurityQuery(c.query)
	if err != nil {
		return nil, err
	}
	list, err := c.activeSessions(c.query.Get("account_id"))
	if err != nil {
		return nil, err
	}
	type sessionView struct {
		ID          string         `json:"id"`
		AccountID   string         `json:"account_id"`
		AccountName string         `json:"account_name,omitempty"`
		Username    string         `json:"username,omitempty"`
		DisplayName string         `json:"display_name,omitempty"`
		Email       string         `json:"email,omitempty"`
		AccountKind id.AccountKind `json:"account_kind,omitempty"`
		IP          string         `json:"ip,omitempty"`
		Geo         *id.SessionGeo `json:"geo,omitempty"`
		UserAgent   string         `json:"user_agent,omitempty"`
		LastSeenAt  *time.Time     `json:"last_seen_at,omitempty"`
		CreatedAt   time.Time      `json:"created_at"`
		ExpiresAt   time.Time      `json:"expires_at"`
		Current     bool           `json:"current"`
	}
	accCache := make(map[string]*id.Account)
	geoCache := make(map[string]*id.SessionGeo)
	buildView := func(s id.Session, geo *id.SessionGeo) (sessionView, error) {
		acc, err := c.lookupAccount(accCache, s.AccountID, false)
		if err != nil {
			return sessionView{}, err
		}
		v := sessionView{
			ID:         s.ID,
			AccountID:  s.AccountID,
			IP:         s.IP,
			Geo:        geo,
			UserAgent:  s.UserAgent,
			LastSeenAt: s.LastSeenAt,
			CreatedAt:  s.CreatedAt,
			ExpiresAt:  s.ExpiresAt,
			Current:    s.ID == c.actor.SessionID && s.RealmID == c.actor.RealmID,
		}
		if acc != nil {
			v.Username = acc.Username
			v.DisplayName = acc.DisplayName
			v.Email = acc.Email
			v.AccountKind = acc.Kind
			v.AccountName = accountDisplayName(acc)
		}
		return v, nil
	}
	qLower := strings.ToLower(sf.q)
	out := pagex.Page[sessionView]{Items: []sessionView{}, Limit: c.page.Limit, Offset: c.page.Offset}
	for _, s := range list {
		if sf.ip != "" && s.IP != sf.ip {
			continue
		}
		if !matchesTimeRange(sessionActivityTime(s), sf.since, sf.until) {
			continue
		}
		var geo *id.SessionGeo
		if sf.country != "" || sf.city != "" || qLower != "" {
			geo = lookupGeoCached(geoCache, c.cfg.GeoLookup, s.IP)
		}
		if !matchesGeo(geo, sf.country, sf.city) {
			continue
		}
		if qLower != "" {
			v, err := buildView(s, geo)
			if err != nil {
				return nil, err
			}
			geoText := ""
			if geo != nil {
				geoText = strings.Join([]string{geo.City, geo.Region, geo.Country, geo.CountryCode}, " ")
			}
			text := strings.Join([]string{v.ID, v.AccountID, v.AccountName, v.Username, v.DisplayName, v.Email, v.IP, v.UserAgent, geoText}, " ")
			if !strings.Contains(strings.ToLower(text), qLower) {
				continue
			}
			if out.Total >= out.Offset && len(out.Items) < out.Limit {
				out.Items = append(out.Items, v)
			}
			out.Total++
			continue
		}
		if out.Total >= out.Offset && len(out.Items) < out.Limit {
			if sf.country == "" && sf.city == "" {
				geo = lookupGeoCached(geoCache, c.cfg.GeoLookup, s.IP)
			}
			v, err := buildView(s, geo)
			if err != nil {
				return nil, err
			}
			out.Items = append(out.Items, v)
		}
		out.Total++
	}
	out.NextCursor = c.setNextCursor(out.Total, out.Offset, len(out.Items))
	return out, nil
}

func (c *request) lookupAccount(cache map[string]*id.Account, accountID string, fallbackSystemRealm bool) (*id.Account, error) {
	if accountID == "" {
		return nil, nil
	}
	key := accountID
	if fallbackSystemRealm {
		key = "actor:" + accountID
	}
	if acc, seen := cache[key]; seen {
		return acc, nil
	}
	fetch := func(realmID string) (*id.Account, error) {
		found, err := c.tx.GetAccount(c.ctx, realmID, accountID)
		if errors.Is(err, domain.ErrNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		cp := found
		return &cp, nil
	}
	acc, err := fetch(c.realm.ID)
	if err != nil {
		return nil, err
	}
	if acc == nil && fallbackSystemRealm && c.realm.ID != id.SystemRealmID {
		acc, err = fetch(id.SystemRealmID)
		if err != nil {
			return nil, err
		}
	}
	cache[key] = acc
	return acc, nil
}

func accountDisplayName(acc *id.Account) string {
	if acc == nil {
		return ""
	}
	switch {
	case strings.TrimSpace(acc.DisplayName) != "":
		return strings.TrimSpace(acc.DisplayName)
	case strings.TrimSpace(acc.Username) != "":
		return strings.TrimSpace(acc.Username)
	default:
		return strings.TrimSpace(acc.Email)
	}
}

func (c *request) revokeAdminSession() (any, error) {
	return nil, c.tx.RevokeSession(c.ctx, c.realm.ID, c.id)
}

type auditView struct {
	da.Event
	Target string         `json:"target"` // Required by the admin API even for untargeted events.
	Geo    *id.SessionGeo `json:"geo,omitempty"`
}

func (c *request) listAudits() (any, error) {
	sf, err := parseSecurityQuery(c.query)
	if err != nil {
		return nil, err
	}
	accCache := make(map[string]*id.Account)
	geoCache := make(map[string]*id.SessionGeo)
	project := func(ev da.Event) (auditView, error) {
		if ev.ActorID != "" && (ev.ActorName == "" || ev.ActorName == ev.ActorID) {
			acc, err := c.lookupAccount(accCache, ev.ActorID, true)
			if err != nil {
				return auditView{}, err
			}
			if name := accountDisplayName(acc); name != "" {
				ev.ActorName = name
			}
		}
		return auditView{Event: ev, Target: ev.Target, Geo: lookupGeoCached(geoCache, c.cfg.GeoLookup, ev.IP)}, nil
	}
	qLower := strings.ToLower(sf.q)
	f := store.AuditEventFilter{
		RealmID: c.realm.ID,
		IP:      sf.ip,
		Since:   sf.since,
		Until:   sf.until,
		Limit:   c.page.Limit,
		Offset:  c.page.Offset,
	}
	if sf.country == "" && sf.city == "" && qLower == "" {
		page, err := c.tx.PageAudits(c.ctx, f)
		if err != nil {
			return nil, err
		}
		out := pagex.Page[auditView]{Total: page.Total, Items: make([]auditView, 0, len(page.Items)), Limit: page.Limit, Offset: page.Offset}
		for _, ev := range page.Items {
			v, err := project(ev)
			if err != nil {
				return nil, err
			}
			out.Items = append(out.Items, v)
		}
		return out, nil
	}
	if (sf.country != "" || sf.city != "") && c.cfg.GeoLookup == nil {
		return pagex.Page[auditView]{Items: []auditView{}, Limit: c.page.Limit, Offset: c.page.Offset}, nil
	}
	return filterPage(c, func(offset int) (pagex.Page[da.Event], error) {
		f.Limit, f.Offset = 200, offset
		return c.tx.PageAudits(c.ctx, f)
	}, func(ev da.Event) (auditView, bool, error) {
		geo := lookupGeoCached(geoCache, c.cfg.GeoLookup, ev.IP)
		if !matchesGeo(geo, sf.country, sf.city) {
			return auditView{}, false, nil
		}
		if qLower == "" {
			v, err := project(ev)
			return v, true, err
		}
		geoText := ""
		if geo != nil {
			geoText = strings.Join([]string{geo.City, geo.Region, geo.Country, geo.CountryCode}, " ")
		}
		cheap := strings.Join([]string{ev.ActorID, ev.ActorName, ev.Action, ev.Target, ev.IP, geoText}, " ")
		if strings.Contains(strings.ToLower(cheap), qLower) {
			v, err := project(ev)
			return v, true, err
		}
		v, err := project(ev)
		if err != nil {
			return auditView{}, false, err
		}
		return v, strings.Contains(strings.ToLower(v.ActorName), qLower), nil
	})
}

type loginView struct {
	da.LoginEvent
	Identifier  string          `json:"identifier"` // Required even when the stored event omits it.
	Outcome     da.LoginOutcome `json:"outcome"`
	Reason      string          `json:"reason,omitempty"`
	Geo         *id.SessionGeo  `json:"geo,omitempty"`
	AccountName string          `json:"account_name,omitempty"`
	Username    string          `json:"username,omitempty"`
}

func (c *request) listLoginEvents() (any, error) {
	sf, err := parseSecurityQuery(c.query)
	if err != nil {
		return nil, err
	}
	q := strings.ToLower(sf.q)
	accCache := make(map[string]*id.Account)
	geoCache := make(map[string]*id.SessionGeo)
	project := func(ev da.LoginEvent) (loginView, error) {
		geo := lookupGeoCached(geoCache, c.cfg.GeoLookup, ev.IP)
		var accName, username string
		acc, err := c.lookupAccount(accCache, ev.AccountID, false)
		if err != nil {
			return loginView{}, err
		}
		if acc != nil {
			username = acc.Username
			accName = accountDisplayName(acc)
		}
		return loginView{
			LoginEvent: ev, Identifier: ev.Identifier, Outcome: ev.Result, Reason: ev.FailureReason,
			Geo: geo, AccountName: accName, Username: username,
		}, nil
	}
	// Only free-text or geo filtering needs derived account/location fields before
	// pagination. A normal page must not enrich the realm's entire history.
	f := store.LoginEventFilter{
		RealmID: c.realm.ID,
		IP:      sf.ip,
		Since:   sf.since,
		Until:   sf.until,
		Limit:   c.page.Limit,
		Offset:  c.page.Offset,
	}
	if q == "" && sf.country == "" && sf.city == "" {
		page, err := c.tx.PageLoginEvents(c.ctx, f)
		if err != nil {
			return nil, err
		}
		out := pagex.Page[loginView]{Total: page.Total, Items: make([]loginView, 0, len(page.Items)), Limit: page.Limit, Offset: page.Offset, NextCursor: page.NextCursor}
		for _, ev := range page.Items {
			v, err := project(ev)
			if err != nil {
				return nil, err
			}
			out.Items = append(out.Items, v)
		}
		return out, nil
	}
	if (sf.country != "" || sf.city != "") && c.cfg.GeoLookup == nil {
		return pagex.Page[loginView]{Items: []loginView{}, Limit: c.page.Limit, Offset: c.page.Offset}, nil
	}
	return filterPage(c, func(offset int) (pagex.Page[da.LoginEvent], error) {
		f.Limit, f.Offset = 200, offset
		return c.tx.PageLoginEvents(c.ctx, f)
	}, func(ev da.LoginEvent) (loginView, bool, error) {
		geo := lookupGeoCached(geoCache, c.cfg.GeoLookup, ev.IP)
		if !matchesGeo(geo, sf.country, sf.city) {
			return loginView{}, false, nil
		}
		if q == "" {
			v, err := project(ev)
			return v, true, err
		}
		geoText := ""
		if geo != nil {
			geoText = strings.Join([]string{geo.City, geo.Region, geo.Country, geo.CountryCode}, " ")
		}
		cheap := strings.Join([]string{ev.AccountID, ev.Identifier, ev.IP, geoText, ev.Method, ev.FailureReason}, " ")
		if strings.Contains(strings.ToLower(cheap), q) {
			v, err := project(ev)
			return v, true, err
		}
		v, err := project(ev)
		if err != nil {
			return loginView{}, false, err
		}
		names := strings.ToLower(strings.Join([]string{v.AccountName, v.Username}, " "))
		return v, strings.Contains(names, q), nil
	})
}

// Invitations returns the service to mount on identity.Config so redemption
// also rechecks the issuer's current rights, including the assigned role.
func (h *Handler) Invitations() *iam.InvitationService {
	if !enabled(h.cfg.Features.AllowInvitations) {
		return nil
	}
	return h.invitations
}

func (h *Handler) authorizeInvitation(ctx context.Context, tx store.Store, actor id.Principal, realmID, scopeID, roleID string) error {
	if actor.RealmID != id.SystemRealmID || h.cfg.Mode == ModeSingleRealm && realmID != h.cfg.RealmID {
		return iam.ErrForbidden
	}
	rm, err := tx.GetRealm(ctx, realmID)
	if err != nil {
		return err
	}
	if !rm.Enabled {
		return iam.ErrRealmDisabled
	}
	if actor.CredentialID != "" {
		actor, err = h.rt.Identity.VerifyDeferredCredentialOnStore(ctx, tx, actor, "")
		if err != nil {
			return err
		}
	}
	c := request{Handler: h, ctx: ctx, tx: tx, actor: actor, realm: rm}
	if err := c.require("iam:invitations.write", rm.RootScopeID); err != nil {
		return err
	}
	if err := c.require("iam:invitations.write", scopeID); err != nil {
		return err
	}
	if roleID != "" {
		if err := c.require("iam:bindings.write", scopeID); err != nil {
			return err
		}
		return h.rt.Policy.ValidateBindingWrite(ctx, tx, actor, authz.PolicyBinding{
			RealmID: realmID, ScopeID: scopeID, RoleID: roleID, SubjectType: authz.SubjectTypeAccount, SubjectID: actor.AccountID,
		})
	}
	return nil
}

func (c *request) listInvitations() (any, error) {
	q := c.query
	statusFilter := id.InvitationStatus(strings.ToLower(strings.TrimSpace(q.Get("status"))))
	switch statusFilter {
	case "", id.InvitationPending, id.InvitationAccepted, id.InvitationRevoked, id.InvitationExpired:
	default:
		return nil, invalidField("status", "invalid invitation status")
	}
	qLower := strings.ToLower(strings.TrimSpace(q.Get("q")))
	hasSort := q.Get("sort") != "" || q.Get("sort_by") != "" || q.Get("sort_dir") != ""
	sortBy, sortDir, err := parseSort(q, "issued_at", "desc", "issued_at", "expires_at", "email")
	if err != nil {
		return nil, err
	}
	f := store.InvitationFilter{RealmID: c.realm.ID, Status: statusFilter, Limit: c.page.Limit, Offset: c.page.Offset}
	if qLower == "" && !hasSort {
		page, err := c.tx.PageInvitations(c.ctx, f, c.now)
		if err != nil {
			return nil, err
		}
		page.NextCursor = c.setNextCursor(page.Total, page.Offset, len(page.Items))
		return page, nil
	}
	var matched []id.Invitation
	for offset, scanned := 0, 0; scanned < maxFilterScanRows; {
		f.Limit, f.Offset = 200, offset
		page, err := c.tx.PageInvitations(c.ctx, f, c.now)
		if err != nil {
			return nil, err
		}
		for _, inv := range page.Items {
			scanned++
			if qLower != "" {
				hay := strings.ToLower(strings.Join([]string{inv.ID, inv.Email, inv.AccountID, inv.RoleID, inv.ScopeID}, " "))
				if !strings.Contains(hay, qLower) {
					continue
				}
			}
			matched = append(matched, inv)
		}
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Total {
			break
		}
	}
	if hasSort {
		slices.SortFunc(matched, func(a, b id.Invitation) int {
			var cmp int
			switch sortBy {
			case "expires_at":
				cmp = a.ExpiresAt.Compare(b.ExpiresAt)
			case "email":
				cmp = strings.Compare(strings.ToLower(a.Email), strings.ToLower(b.Email))
			default:
				cmp = a.IssuedAt.Compare(b.IssuedAt)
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

func (c *request) invitation() (any, error) {
	if c.r.Method == http.MethodDelete {
		if len(c.body) > 0 {
			if err := c.decode(&struct{}{}); err != nil {
				return nil, err
			}
		}
		return nil, c.invitations.Revoke(c.ctx, c.realm.ID, c.id)
	}
	var in struct {
		ScopeID   string `json:"scope_id"`
		AccountID string `json:"account_id"`
		Email     string `json:"email"`
		RoleID    string `json:"role_id"`
		Max       int    `json:"max_uses"`
		Hours     int    `json:"expires_in_hours"`
	}
	if err := c.decode(&in); err != nil || in.Hours < 0 || in.Hours > 720 {
		return nil, domain.ErrInvalid
	}
	inv, proof, err := c.invitations.Create(c.ctx, id.InvitationSpec{
		RealmID: c.realm.ID, ScopeID: in.ScopeID, AccountID: in.AccountID, Email: in.Email, RoleID: in.RoleID,
		MaxUses: in.Max, TTL: time.Duration(in.Hours) * time.Hour,
	})
	if err != nil {
		return nil, err
	}
	c.event.ResourceID, c.event.ScopeID = inv.ID, inv.ScopeID
	return struct {
		id.Invitation
		URL string `json:"invite_url"`
	}{inv, "/register#invite_token=" + url.QueryEscape(proof)}, nil
}
