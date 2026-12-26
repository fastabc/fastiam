package admin

import (
	"context"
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
	list, err := c.activeSessions(c.query.Get("account_id"))
	if err != nil {
		return nil, err
	}
	type sessionView struct {
		ID         string     `json:"id"`
		AccountID  string     `json:"account_id"`
		IP         string     `json:"ip,omitempty"`
		UserAgent  string     `json:"user_agent,omitempty"`
		LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
		CreatedAt  time.Time  `json:"created_at"`
		ExpiresAt  time.Time  `json:"expires_at"`
		Current    bool       `json:"current"`
	}
	out := domain.Page[sessionView]{Total: len(list), Items: []sessionView{}, Limit: c.page.Limit, Offset: c.page.Offset}
	start := min(len(list), out.Offset)
	for _, s := range list[start : start+min(out.Limit, len(list)-start)] {
		out.Items = append(out.Items, sessionView{ID: s.ID, AccountID: s.AccountID, IP: s.IP, UserAgent: s.UserAgent, LastSeenAt: s.LastSeenAt, CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt, Current: s.ID == c.actor.SessionID && s.RealmID == c.actor.RealmID})
	}
	return out, nil
}

func (c *request) revokeAdminSession() (any, error) {
	return nil, c.tx.RevokeSession(c.ctx, c.realm.ID, c.id)
}

func (c *request) listAudits() (any, error) {
	return c.tx.PageAudits(c.ctx, store.AuditEventFilter{RealmID: c.realm.ID, Limit: c.page.Limit, Offset: c.page.Offset, Search: c.query.Get("q")})
}

type loginView struct {
	da.LoginEvent
	Outcome da.LoginOutcome `json:"outcome"`
	Reason  string          `json:"reason,omitempty"`
}

func (c *request) listLoginEvents() (any, error) {
	q := strings.ToLower(c.query.Get("q"))
	return filterPage(c, func(offset int) (domain.Page[da.LoginEvent], error) {
		return c.tx.PageLoginEvents(c.ctx, store.LoginEventFilter{RealmID: c.realm.ID, Limit: 200, Offset: offset})
	}, func(ev da.LoginEvent) (loginView, bool) {
		match := q == "" || strings.Contains(strings.ToLower(strings.Join([]string{ev.AccountID, ev.Identifier, ev.IP, ev.Method, ev.FailureReason}, " ")), q)
		return loginView{ev, ev.Result, ev.FailureReason}, match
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
		actor, err = h.rt.IAM.VerifyDeferredCredentialOnStore(ctx, tx, actor, "")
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
	return c.tx.PageInvitations(c.ctx, store.InvitationFilter{RealmID: c.realm.ID, Limit: c.page.Limit, Offset: c.page.Offset}, c.now)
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
