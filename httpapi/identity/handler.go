// Package identity mounts standard net/http ServeMux endpoints for login, logout,
// registration, MFA enrollment/verification, Step-Up, sessions, and PATs.
package identity

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastkit/httpx"
)

const defaultOAuthLinkReturnURL = "/account?tab=security"

// Config configures the mountable identity HTTP handler.
type Config struct {
	RealmID              string // required default realm ID
	Auth                 *iam.AuthService
	CSRF                 middleware.CSRFConfig
	OAuthCallbackBaseURL string // optional base URL (scheme+host+prefix) used when IdP RedirectURL is empty
	OAuthLinkReturnURL   string // optional default relative return path after OAuth link callback (default "/account?tab=security")
}

// Handler serves the core /auth/* endpoints on a pure net/http ServeMux.
type Handler struct {
	auth                 *iam.AuthService
	realmID              string
	oauthCallbackBaseURL string
	oauthLinkReturnURL   string
	mux                  *http.ServeMux
}

// NewHandler constructs a ready-to-mount identity HTTP handler.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.Auth == nil || strings.TrimSpace(cfg.RealmID) == "" {
		return nil, errors.New("httpapi/identity: Auth and RealmID are required")
	}
	returnURL := strings.TrimSpace(cfg.OAuthLinkReturnURL)
	if returnURL == "" {
		returnURL = defaultOAuthLinkReturnURL
	}
	if _, err := sanitizeRelativeReturnPath(returnURL); err != nil {
		return nil, errors.New("httpapi/identity: OAuthLinkReturnURL must be a safe relative path")
	}
	h := &Handler{
		auth:                 cfg.Auth,
		realmID:              strings.TrimSpace(cfg.RealmID),
		oauthCallbackBaseURL: strings.TrimRight(strings.TrimSpace(cfg.OAuthCallbackBaseURL), "/"),
		oauthLinkReturnURL:   returnURL,
		mux:                  http.NewServeMux(),
	}
	allowed := domainid.NewRealmSet(h.realmID)
	authn := middleware.Authenticate(h.auth, allowed, true)
	csrf := middleware.CSRF(cfg.CSRF)
	session := func(next http.HandlerFunc) http.Handler {
		return authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := domainid.PrincipalFrom(r.Context())
			if !ok || p.Kind != domainid.AccountKindHuman || p.CredentialKind != domainid.AuthenticatedSession || p.SessionID == "" {
				writeIAMError(w, iam.ErrForbidden)
				return
			}
			next(w, r)
		}))
	}

	h.mux.Handle("POST /auth/login", http.HandlerFunc(h.handleLogin))
	h.mux.Handle("POST /auth/register", http.HandlerFunc(h.handleRegister))
	h.mux.Handle("POST /auth/logout", csrf(session(h.handleLogout)))
	h.mux.Handle("GET /auth/me", authn(http.HandlerFunc(h.handleMe)))
	h.mux.Handle("GET /auth/sessions", session(h.handleListSessions))
	h.mux.Handle("DELETE /auth/sessions/{id}", csrf(session(h.handleRevokeSession)))
	h.mux.Handle("POST /auth/step-up", csrf(session(h.handleStepUp)))
	h.mux.Handle("POST /auth/mfa/enroll", csrf(session(h.handleMFAEnroll)))
	h.mux.Handle("POST /auth/mfa/confirm", csrf(session(h.handleMFAConfirm)))
	h.mux.Handle("POST /auth/mfa/disable", csrf(session(h.handleMFADisable)))
	h.mux.Handle("POST /auth/tokens", csrf(session(h.handleCreateToken)))
	h.mux.Handle("GET /auth/tokens", session(h.handleListTokens))
	h.mux.Handle("DELETE /auth/tokens/{id}", csrf(session(h.handleRevokeToken)))
	h.mux.Handle("GET /auth/oauth/links", session(h.handleListOAuthLinks))
	h.mux.Handle("POST /auth/oauth/links/{provider}/start", csrf(session(h.handleStartOAuthLink)))
	h.mux.Handle("GET /auth/oauth/links/{provider}/callback", http.HandlerFunc(h.handleOAuthLinkCallback))
	h.mux.Handle("POST /auth/oauth/links/{provider}/callback", http.HandlerFunc(h.handleOAuthLinkCallback))
	h.mux.Handle("POST /auth/oauth/links/complete", csrf(session(h.handleCompleteOAuthLink)))
	h.mux.Handle("DELETE /auth/oauth/links/{provider}", csrf(session(h.handleUnlinkOAuthIdentity)))
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password"`
		TOTPCode   string `json:"totp_code,omitempty"`
	}
	if err := httpx.DecodeJSON(w, r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "ERR_INVALID_JSON", "invalid request body")
		return
	}
	meta := domain.RequestMetaForRequest(r)
	res, err := h.auth.Login(r.Context(), domainid.LoginInput{
		RealmID:    h.realmID,
		Identifier: body.Identifier,
		Password:   body.Password,
		TOTPCode:   body.TOTPCode,
		IP:         meta.IP,
		UserAgent:  meta.UserAgent,
		HTTPS:      meta.HTTPS,
	})
	if err != nil {
		writeIAMError(w, err)
		return
	}
	if res.Cookie != nil {
		http.SetCookie(w, res.Cookie)
	}
	_ = httpx.WriteJSON(w, http.StatusOK, res.AuthResult)
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	var body iam.SelfRegisterInput
	if err := httpx.DecodeJSON(w, r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "ERR_INVALID_JSON", "invalid request body")
		return
	}
	meta := domain.RequestMetaForRequest(r)
	res, err := h.auth.SelfRegister(r.Context(), h.realmID, body, meta)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	if res.Cookie != nil {
		http.SetCookie(w, res.Cookie)
	}
	_ = httpx.WriteJSON(w, http.StatusCreated, res.AuthResult)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	meta := domain.RequestMetaForRequest(r)
	tok := httpx.ExtractBearerToken(r)
	if tok == "" {
		if rm, err := h.auth.Realms().Get(r.Context(), h.realmID); err == nil {
			if c, cerr := r.Cookie(h.auth.RequestCookieName(r, rm)); cerr == nil {
				tok = c.Value
			}
		}
	}
	cookie, err := h.auth.Logout(r.Context(), h.realmID, tok, meta.HTTPS)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	if cookie != nil {
		http.SetCookie(w, cookie)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	// Only disclose enrollment status for an authenticated user's own session.
	if p.Kind == domainid.AccountKindHuman && p.CredentialKind == domainid.AuthenticatedSession {
		enabled, err := h.auth.HasActiveTOTP(r.Context(), p.RealmID, p.AccountID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "ERR_INTERNAL", "failed to read enrollment")
			return
		}
		_ = httpx.WriteJSON(w, http.StatusOK, struct {
			domainid.Principal
			TOTPEnabled bool `json:"totp_enabled"`
		}{p, enabled})
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, p)
}

func (h *Handler) handleListSessions(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	list, err := h.auth.ListSessions(r.Context(), p.RealmID, p.AccountID)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (h *Handler) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	if err := h.auth.RevokeOwnCredential(r.Context(), domainid.AuthenticatedSession, r.PathValue("id")); err != nil {
		writeIAMError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleStepUp(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	var body struct {
		Method   string `json:"method,omitempty"`
		Action   string `json:"action"`
		TargetID string `json:"target_id,omitempty"`
		Password string `json:"password,omitempty"`
		TOTPCode string `json:"totp_code,omitempty"`
	}
	if err := httpx.DecodeJSON(w, r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "ERR_INVALID_JSON", "invalid request body")
		return
	}
	res, err := h.auth.IssueStepUpToken(r.Context(), iam.StepUpInput{
		Principal: p,
		Method:    body.Method,
		Action:    body.Action,
		TargetID:  body.TargetID,
		Password:  body.Password,
		TOTPCode:  body.TOTPCode,
	})
	if err != nil {
		writeIAMError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) handleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	res, err := h.auth.SetupTOTP(r.Context(), p.RealmID, p.AccountID)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	var body struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	if err := httpx.DecodeJSON(w, r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "ERR_INVALID_JSON", "invalid request body")
		return
	}
	res, err := h.auth.EnableTOTP(r.Context(), p.RealmID, p.AccountID, body.Secret, body.Code)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	var body struct {
		Code string `json:"code"`
	}
	if err := httpx.DecodeJSON(w, r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "ERR_INVALID_JSON", "invalid request body")
		return
	}
	if err := h.auth.DisableTOTP(r.Context(), p.RealmID, p.AccountID, body.Code); err != nil {
		writeIAMError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	var body struct {
		Name        string   `json:"name"`
		ScopeID     string   `json:"scope_id,omitempty"`
		Permissions []string `json:"permissions,omitempty"`
	}
	if err := httpx.DecodeJSON(w, r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "ERR_INVALID_JSON", "invalid request body")
		return
	}
	raw, cred, err := h.auth.IssuePAT(r.Context(), domainid.TokenSpec{
		RealmID:     p.RealmID,
		AccountID:   p.AccountID,
		Name:        body.Name,
		ScopeID:     body.ScopeID,
		Permissions: body.Permissions,
	})
	if err != nil {
		writeIAMError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusCreated, map[string]any{"credential": cred, "token": raw})
}

func (h *Handler) handleListTokens(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	list, err := h.auth.ListCredentials(r.Context(), p.RealmID, p.AccountID, domainid.CredentialTypePAT)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (h *Handler) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if err := h.auth.RevokeOwnCredential(r.Context(), domainid.AuthenticatedPAT, r.PathValue("id")); err != nil {
		writeIAMError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func oauthLinkStateCookieName(https bool) string {
	if https {
		return "__Host-iam_oauth_link_state"
	}
	return "_iam_oauth_link_state"
}

func oauthLinkReturnCookieName(https bool) string {
	if https {
		return "__Host-iam_oauth_link_return"
	}
	return "_iam_oauth_link_return"
}

func sanitizeRelativeReturnPath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 512 || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") {
		return "", errors.New("invalid return_to path")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '\\' || c == '#' {
			return "", errors.New("invalid return_to path")
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" || u.Fragment != "" {
		return "", errors.New("invalid return_to path")
	}
	return s, nil
}

func (h *Handler) handleListOAuthLinks(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	res, err := h.auth.ListOAuthLinks(r.Context(), p)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, res)
}

func (h *Handler) handleStartOAuthLink(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	providerID := strings.TrimSpace(r.PathValue("provider"))
	var body struct {
		RedirectURI string `json:"redirect_uri,omitempty"`
		ReturnTo    string `json:"return_to,omitempty"`
	}
	if err := httpx.DecodeOptionalJSON(w, r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "ERR_INVALID_JSON", "invalid request body")
		return
	}
	returnTo := h.oauthLinkReturnURL
	if strings.TrimSpace(body.ReturnTo) != "" {
		clean, err := sanitizeRelativeReturnPath(body.ReturnTo)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "ERR_INVALID", "invalid return_to path")
			return
		}
		returnTo = clean
	}

	meta := domain.RequestMetaForRequest(r)
	callbackURL := strings.TrimSpace(body.RedirectURI)
	if callbackURL == "" {
		if h.oauthCallbackBaseURL != "" {
			callbackURL = h.oauthCallbackBaseURL + "/oauth/links/" + url.PathEscape(providerID) + "/callback"
		} else {
			if meta.Authority == "" {
				writeErr(w, http.StatusBadRequest, "ERR_INVALID", "unable to determine oauth callback URL")
				return
			}
			scheme := "http"
			if meta.HTTPS {
				scheme = "https"
			}
			prefix := "/auth"
			if idx := strings.Index(r.URL.Path, "/oauth/links/"); idx >= 0 {
				prefix = r.URL.Path[:idx]
			}
			callbackURL = scheme + "://" + meta.Authority + prefix + "/oauth/links/" + url.PathEscape(providerID) + "/callback"
		}
	}

	authURL, state, err := h.auth.StartOAuthLink(r.Context(), p, providerID, callbackURL)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oauthLinkStateCookieName(meta.HTTPS),
		Value:    state,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   meta.HTTPS,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     oauthLinkReturnCookieName(meta.HTTPS),
		Value:    url.QueryEscape(returnTo),
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   meta.HTTPS,
		SameSite: http.SameSiteLaxMode,
	})
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]string{"auth_url": authURL})
}

func (h *Handler) handleOAuthLinkCallback(w http.ResponseWriter, r *http.Request) {
	providerID := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	meta := domain.RequestMetaForRequest(r)

	returnTo := h.oauthLinkReturnURL
	if c, err := r.Cookie(oauthLinkReturnCookieName(meta.HTTPS)); err == nil {
		if decoded, uerr := url.QueryUnescape(c.Value); uerr == nil {
			if clean, serr := sanitizeRelativeReturnPath(decoded); serr == nil && clean != "" {
				returnTo = clean
			}
		}
	}

	// Always clear transient OAuth link cookies.
	for _, name := range []string{oauthLinkStateCookieName(meta.HTTPS), oauthLinkReturnCookieName(meta.HTTPS)} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   meta.HTTPS,
			SameSite: http.SameSiteLaxMode,
		})
	}

	redirectResult := func(vals url.Values) {
		http.Redirect(w, r, returnTo+"#"+vals.Encode(), http.StatusSeeOther)
	}
	redirectErr := func(code string) {
		redirectResult(url.Values{"oauth_link_error": {code}, "oauth_provider": {providerID}})
	}

	var code, state, oauthErr, appleUser string
	requireStateCookie := true
	if r.Method == http.MethodPost {
		idp, err := h.auth.IdPs().Get(r.Context(), h.realmID, providerID)
		if err != nil || !idp.Enabled {
			redirectErr("provider_unavailable")
			return
		}
		if idp.Kind == domainid.IdPKindApple {
			requireStateCookie = false
		}
		if err := r.ParseForm(); err != nil {
			redirectErr("invalid_callback")
			return
		}
		code = r.FormValue("code")
		state = r.FormValue("state")
		oauthErr = r.FormValue("error")
		if idp.Kind == domainid.IdPKindApple {
			appleUser = r.FormValue("user")
		}
	} else {
		q := r.URL.Query()
		code = q.Get("code")
		state = q.Get("state")
		oauthErr = q.Get("error")
	}

	if requireStateCookie {
		c, err := r.Cookie(oauthLinkStateCookieName(meta.HTTPS))
		if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
			redirectErr("invalid_state")
			return
		}
	}
	if oauthErr != "" {
		redirectErr("provider_rejected")
		return
	}

	ticket, err := h.auth.HandleOAuthLinkCallback(r.Context(), h.realmID, providerID, code, state, appleUser)
	if err != nil {
		redirectErr(oauthLinkCallbackErrorCode(err))
		return
	}
	redirectResult(url.Values{"oauth_link_ticket": {ticket}, "oauth_provider": {providerID}})
}

func oauthLinkCallbackErrorCode(err error) string {
	switch {
	case errors.Is(err, iam.ErrOAuthInvalidState):
		return "invalid_state"
	case errors.Is(err, iam.ErrOAuthIdentityAlreadyLinked):
		return "already_linked"
	case errors.Is(err, iam.ErrOAuthProviderAlreadyLinked):
		return "provider_already_linked"
	case errors.Is(err, iam.ErrOAuthDomainDenied):
		return "domain_denied"
	case errors.Is(err, iam.ErrIdPDisabled), errors.Is(err, iam.ErrIdPNotFound):
		return "provider_unavailable"
	default:
		return "link_failed"
	}
}

func (h *Handler) handleCompleteOAuthLink(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	var body struct {
		Ticket string `json:"ticket"`
	}
	if err := httpx.DecodeJSON(w, r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "ERR_INVALID_JSON", "invalid request body")
		return
	}
	linked, err := h.auth.CompleteOAuthLink(r.Context(), p, body.Ticket)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]any{"identity": linked})
}

func (h *Handler) handleUnlinkOAuthIdentity(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	if err := h.auth.UnlinkOAuthIdentity(r.Context(), p, r.PathValue("provider")); err != nil {
		writeIAMError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	_ = httpx.WriteJSON(w, status, struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}{Code: code, Error: msg})
}

func writeIAMError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, iam.ErrInvalidCredentials), errors.Is(err, iam.ErrUnauthorized), errors.Is(err, iam.ErrSessionExpired), errors.Is(err, iam.ErrRealmMismatch):
		writeErr(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", err.Error())
	case errors.Is(err, iam.ErrRateLimited):
		writeErr(w, http.StatusTooManyRequests, "ERR_RATE_LIMITED", err.Error())
	case errors.Is(err, iam.ErrRegistrationDisabled):
		writeErr(w, http.StatusForbidden, "ERR_REGISTRATION_DISABLED", "registration disabled")
	case errors.Is(err, iam.ErrForbidden), errors.Is(err, iam.ErrAccountLocked), errors.Is(err, iam.ErrAccountInactive), errors.Is(err, iam.ErrAccountExpired), errors.Is(err, iam.ErrRealmDisabled), errors.Is(err, iam.ErrIdPDisabled), errors.Is(err, iam.ErrOAuthDomainDenied):
		writeErr(w, http.StatusForbidden, "ERR_FORBIDDEN", err.Error())
	case errors.Is(err, iam.ErrOAuthIdentityAlreadyLinked):
		writeErr(w, http.StatusConflict, "ERR_OAUTH_IDENTITY_ALREADY_LINKED", err.Error())
	case errors.Is(err, iam.ErrOAuthProviderAlreadyLinked):
		writeErr(w, http.StatusConflict, "ERR_OAUTH_PROVIDER_ALREADY_LINKED", err.Error())
	case errors.Is(err, iam.ErrCannotUnlinkLastAuthMethod):
		writeErr(w, http.StatusConflict, "ERR_CANNOT_UNLINK_LAST_AUTH_METHOD", err.Error())
	case errors.Is(err, iam.ErrIdPNotFound), errors.Is(err, domain.ErrNotFound):
		writeErr(w, http.StatusNotFound, "ERR_NOT_FOUND", err.Error())
	case errors.Is(err, iam.ErrOAuthInvalidState):
		writeErr(w, http.StatusBadRequest, "ERR_OAUTH_INVALID_STATE", err.Error())
	case errors.Is(err, iam.ErrTOTPRequired):
		writeErr(w, http.StatusUnauthorized, "ERR_TOTP_REQUIRED", "verification code required")
	case errors.Is(err, iam.ErrInvalidTOTP), errors.Is(err, iam.ErrTOTPReplayed):
		writeErr(w, http.StatusUnauthorized, "ERR_INVALID_TOTP", "verification code invalid or already used")
	default:
		writeErr(w, http.StatusBadRequest, "ERR_INVALID", err.Error())
	}
}
