package identity

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastkit/httpx"
	"github.com/fastabc/fastkit/jsonx"
	"github.com/fastabc/fastkit/netx"
)

var strictJSON = httpx.WithJSONOptions(jsonx.Options{RequireObject: true, RejectNull: true, DuplicateKeys: jsonx.StructFold, DisallowUnknownFields: true, MaxDepth: 32})

// Check delivery before consuming an invitation or replacing a working session.
func (h *Handler) sessionTransport(w http.ResponseWriter, r *http.Request) bool {
	if !h.cookieOnly {
		return true
	}
	rm, err := h.auth.Realms().Get(r.Context(), h.realmID)
	if err != nil {
		writeIAMError(w, err)
		return false
	}
	c := h.auth.BuildSessionCookieForContext(r.Context(), rm, "check", time.Time{}, middleware.RequestMetaForRequest(r).HTTPS || r.TLS != nil)
	if !secureCookie(c) {
		middleware.WriteError(w, 503, "ERR_SERVICE_UNAVAILABLE", "secure session cookie unavailable")
		return false
	}
	return true
}

func secureCookie(c *http.Cookie) bool {
	return c != nil && c.Valid() == nil && c.Value != "" && strings.HasPrefix(c.Name, "__Host-") && c.HttpOnly && c.Secure && c.Path == "/" && c.Domain == "" && c.SameSite == http.SameSiteLaxMode
}

func (h *Handler) writeSession(w http.ResponseWriter, res iam.SessionResult, status int) {
	if h.cookieOnly {
		if !secureCookie(res.Cookie) {
			middleware.WriteError(w, 503, "ERR_SERVICE_UNAVAILABLE", "secure session cookie unavailable")
			return
		}
		res.Token = ""
	}
	if res.Cookie != nil {
		http.SetCookie(w, res.Cookie)
	}
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	_ = httpx.WriteJSON(w, status, sessionResponse{Token: res.Token, Session: res.Session, Account: res.Account})
}

func (h *Handler) handleInvitationRegister(w http.ResponseWriter, r *http.Request) {
	if !h.sessionTransport(w, r) {
		return
	}
	var body struct {
		InviteToken string `json:"invite_token"`
		Email       string `json:"email"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
	}
	if err := httpx.DecodeJSON(w, r, 16<<10, &body, strictJSON); err != nil {
		writeDecodeError(w, err)
		return
	}
	meta := middleware.RequestMetaForRequest(r)
	meta.HTTPS = meta.HTTPS || r.TLS != nil
	res, err := h.invitations.Register(r.Context(), h.realmID, iam.InvitationRegisterInput{
		Token: body.InviteToken, Email: body.Email, Username: body.Username, DisplayName: body.DisplayName, Password: body.Password,
	}, meta)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	h.writeSession(w, res.SessionResult, http.StatusCreated)
}

var presetAvatar = regexp.MustCompile(`^preset:[a-zA-Z0-9_-]{1,64}$`)

func (h *Handler) allowedAvatar(raw string) bool {
	if raw == "" || presetAvatar.MatchString(raw) {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 512 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "\\") {
		return false
	}
	gotAuth, err := netx.ParseAuthority(u.Host, netx.AuthorityOptions{DefaultPort: 443})
	if err != nil {
		return false
	}
	for _, host := range h.profile.avatarHosts {
		if wantAuth, err := netx.ParseAuthority(strings.TrimSpace(host), netx.AuthorityOptions{DefaultPort: 443}); err == nil && gotAuth.Canonical == wantAuth.Canonical {
			return true
		}
	}
	return false
}

func (h *Handler) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	var patch iam.ProfilePatch
	if err := httpx.DecodeJSON(w, r, 8<<10, &patch, strictJSON); err != nil {
		writeDecodeError(w, err)
		return
	}
	if patch.AvatarURL != nil && !h.allowedAvatar(*patch.AvatarURL) {
		writeIAMError(w, domain.ErrInvalid)
		return
	}
	p, _ := domainid.PrincipalFrom(r.Context())
	acc, err := h.auth.UpdateProfile(r.Context(), p, patch)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	totpEnabled, err := h.auth.HasActiveTOTP(r.Context(), p.RealmID, acc.ID)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, struct {
		domainid.Account
		TOTPEnabled bool `json:"totp_enabled"`
	}{Account: acc, TOTPEnabled: totpEnabled})
}

func (h *Handler) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if !h.sessionTransport(w, r) {
		return
	}
	var body struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := httpx.DecodeJSON(w, r, 8<<10, &body, strictJSON); err != nil {
		writeDecodeError(w, err)
		return
	}
	p, _ := domainid.PrincipalFrom(r.Context())
	meta := middleware.RequestMetaForRequest(r)
	meta.HTTPS = meta.HTTPS || r.TLS != nil
	res, err := h.auth.ChangePasswordAndRotateSession(domain.WithRequestMeta(r.Context(), meta), p, body.Current, body.New)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	if h.cookieOnly {
		h.writeSession(w, res, http.StatusNoContent)
		return
	}
	// Native bearer clients need the replacement token, not just Set-Cookie.
	h.writeSession(w, res, http.StatusOK)
}
