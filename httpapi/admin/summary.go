package admin

import (
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	da "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/httpx"
)

type summaryAccounts struct {
	Total      int `json:"total"`
	Enabled    int `json:"enabled"`
	Disabled   int `json:"disabled"`
	Locked     int `json:"locked"`
	MFAEnabled int `json:"mfa_enabled"`
	Service    int `json:"service"`
}

type summaryRoles struct {
	BuiltIn int `json:"built_in"`
	Custom  int `json:"custom"`
}

type summaryResponse struct {
	Accounts              *summaryAccounts `json:"accounts,omitempty"`
	GroupsCount           *int             `json:"groups_count,omitempty"`
	Roles                 *summaryRoles    `json:"roles,omitempty"`
	ConfiguredIdPs        *int             `json:"configured_idps,omitempty"`
	ClientsCount          *int             `json:"clients_count,omitempty"`
	RecentFailedLogins24h *int             `json:"recent_failed_logins_24h,omitempty"`
	ExpiringBindings7d    *int             `json:"expiring_bindings_7d,omitempty"`
	AccountsTotal         *int             `json:"accounts_total,omitempty"`
	AccountsActive        *int             `json:"accounts_active,omitempty"`
	AccountsLocked        *int             `json:"accounts_locked,omitempty"`
	MFAEnrolledRate       *float64         `json:"mfa_enrolled_rate,omitempty"`
	ActiveSessions        *int             `json:"active_sessions,omitempty"`
	PendingInvitations    *int             `json:"pending_invitations,omitempty"`
	IdPsEnabled           *int             `json:"idps_enabled,omitempty"`
	ClientsTotal          *int             `json:"clients_total,omitempty"`
}

func intPtr(v int) *int             { return &v }
func floatPtr(v float64) *float64   { return &v }

func (h *Handler) resolveDiscoveryRealm(r *http.Request) (string, error) {
	values := r.Header.Values("X-FastUI-Realm")
	if len(values) > 1 {
		return "", iam.ErrForbidden
	}
	header := strings.TrimSpace(r.Header.Get("X-FastUI-Realm"))
	query := r.URL.Query()
	for _, vs := range query {
		if len(vs) > 1 {
			return "", domain.ErrInvalid
		}
	}
	selector := query.Get("realm_id")
	target := h.cfg.RealmID
	if h.cfg.Mode == ModeMultiRealm {
		if path := r.PathValue("realmId"); path != "" {
			target = path
		} else if header != "" {
			target = header
		} else if selector != "" {
			target = selector
		}
	}
	if header != "" && header != target || selector != "" && selector != target {
		return "", iam.ErrForbidden
	}
	return target, nil
}

func (h *Handler) serveSummary(w http.ResponseWriter, r *http.Request) {
	p, err := systemPrincipal(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	target, err := h.resolveDiscoveryRealm(r)
	if err != nil {
		writeError(w, err)
		return
	}
	ctx := domain.WithRequestMeta(r.Context(), middleware.RequestMetaForRequest(r))
	now := time.Now().UTC()
	var res summaryResponse

	err = h.rt.Store.WithSnapshot(ctx, func(tx store.Store) error {
		realm, err := tx.GetRealm(ctx, target)
		if err != nil {
			return err
		}
		actor, err := h.rt.Identity.VerifyDeferredCredentialOnStore(ctx, tx, p, "")
		if err != nil {
			return err
		}
		checkPerms := []string{
			"iam:accounts.read",
			"iam:groups.read",
			"iam:roles.read",
			"iam:bindings.read",
			"iam:sessions.read",
			"iam:invitations.read",
			"idp:providers.read",
			"client:apps.read",
			"audit:logs.read",
		}
		reqs := make([]authz.PolicyRequest, len(checkPerms))
		for i, code := range checkPerms {
			reqs[i] = authz.PolicyRequest{Principal: actor, Permission: code, Target: authz.EvalTarget{ScopeID: realm.RootScopeID}}
		}
		allowed, err := h.rt.Policy.CheckManyOnTx(ctx, tx, reqs)
		if err != nil {
			return err
		}
		can := make(map[string]bool, len(checkPerms))
		anyAllowed := false
		for i, ok := range allowed {
			can[checkPerms[i]] = ok
			if ok {
				anyAllowed = true
			}
		}
		if !anyAllowed {
			return iam.ErrForbidden
		}

		f := h.cfg.Features
		if can["iam:accounts.read"] {
			accStats := summaryAccounts{}
			humanTotal := 0
			for offset := 0; ; {
				page, err := tx.PageAccounts(ctx, store.AccountFilter{RealmID: realm.ID, Limit: 200, Offset: offset})
				if err != nil {
					return err
				}
				for _, a := range page.Items {
					accStats.Total++
					v := id.EvaluateAccountAvailability(a, now)
					switch v.EffectiveStatus {
					case id.AccountEffectiveActive:
						accStats.Enabled++
					case id.AccountEffectiveDisabled:
						accStats.Disabled++
					case id.AccountEffectiveTempLocked, id.AccountEffectiveLockedPermanent:
						accStats.Locked++
					}
					if a.Kind == id.AccountKindService {
						accStats.Service++
					} else {
						humanTotal++
					}
					creds, err := tx.ListCredentials(ctx, realm.ID, a.ID, id.CredentialTypeTOTP)
					if err != nil {
						return err
					}
					for _, cred := range creds {
						if cred.RevokedAt == nil && cred.SecretHash != "" {
							accStats.MFAEnabled++
							break
						}
					}
				}
				offset += len(page.Items)
				if len(page.Items) == 0 || offset >= page.Total || offset >= maxFilterScanRows {
					break
				}
			}
			rate := 0.0
			if humanTotal > 0 {
				rate = math.Round((float64(accStats.MFAEnabled)/float64(humanTotal))*10000) / 10000
			}
			res.Accounts = &accStats
			res.AccountsTotal = intPtr(accStats.Total)
			res.AccountsActive = intPtr(accStats.Enabled)
			res.AccountsLocked = intPtr(accStats.Locked)
			res.MFAEnrolledRate = floatPtr(rate)
		}

		if enabled(f.AllowGroups) && can["iam:groups.read"] {
			groups, err := tx.ListGroups(ctx, store.GroupFilter{RealmID: realm.ID})
			if err != nil {
				return err
			}
			res.GroupsCount = intPtr(len(groups))
		}

		if can["iam:roles.read"] {
			roles, err := tx.ListRoles(ctx, store.RoleFilter{RealmID: realm.ID, IncludeShared: true, SystemRealmOnly: &realm.System})
			if err != nil {
				return err
			}
			rs := summaryRoles{}
			for _, role := range roles {
				if role.BuiltIn {
					rs.BuiltIn++
				} else {
					rs.Custom++
				}
			}
			res.Roles = &rs
		}

		if can["iam:sessions.read"] {
			req := &request{Handler: h, ctx: ctx, tx: tx, realm: realm, now: now}
			sessions, err := req.activeSessions("")
			if err != nil {
				return err
			}
			res.ActiveSessions = intPtr(len(sessions))
		}

		if enabled(f.AllowInvitations) && can["iam:invitations.read"] {
			page, err := tx.PageInvitations(ctx, store.InvitationFilter{RealmID: realm.ID, Status: id.InvitationPending, Limit: 1}, now)
			if err != nil {
				return err
			}
			res.PendingInvitations = intPtr(page.Total)
		}

		if enabled(f.AllowIdPs) && can["idp:providers.read"] {
			idps, err := tx.ListIdentityProviders(ctx, realm.ID)
			if err != nil {
				return err
			}
			enabledCount := 0
			for _, p := range idps {
				if p.Enabled {
					enabledCount++
				}
			}
			res.ConfiguredIdPs = intPtr(len(idps))
			res.IdPsEnabled = intPtr(enabledCount)
		}

		if enabled(f.AllowClients) && can["client:apps.read"] {
			clients, err := tx.ListClients(ctx, realm.ID)
			if err != nil {
				return err
			}
			res.ClientsCount = intPtr(len(clients))
			res.ClientsTotal = intPtr(len(clients))
		}

		if can["audit:logs.read"] {
			since := now.Add(-24 * time.Hour)
			page, err := tx.PageLoginEvents(ctx, store.LoginEventFilter{
				RealmID: realm.ID,
				Result:  da.LoginOutcomeFailure,
				Since:   &since,
				Limit:   1,
			})
			if err != nil {
				return err
			}
			res.RecentFailedLogins24h = intPtr(page.Total)
		}

		if can["iam:bindings.read"] {
			expiring := 0
			horizon := now.Add(7 * 24 * time.Hour)
			for offset := 0; ; {
				page, err := tx.PageBindings(ctx, store.BindingFilter{RealmID: realm.ID, Limit: 200, Offset: offset})
				if err != nil {
					return err
				}
				for _, b := range page.Items {
					if b.ExpiresAt != nil && b.ExpiresAt.After(now) && !b.ExpiresAt.After(horizon) {
						expiring++
					}
				}
				offset += len(page.Items)
				if len(page.Items) == 0 || offset >= page.Total || offset >= maxFilterScanRows {
					break
				}
			}
			res.ExpiringBindings7d = intPtr(expiring)
		}
		_ = slices.Sort[[]string]
		return nil
	})
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, res)
}
