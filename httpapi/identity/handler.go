// Package identity mounts standard net/http ServeMux endpoints for login, logout,
// registration, MFA enrollment/verification, Step-Up, sessions, and PATs.
package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastkit/httpx"
)

const defaultOAuthLinkReturnURL = "/account?tab=security"

// Config configures the mountable identity HTTP handler.
type Config struct {
	RealmID                  string // required default realm ID
	Auth                     *iam.AuthService
	CSRF                     middleware.CSRFConfig
	OAuthLinkCallbackBaseURL string // optional base URL up to the handler mount prefix (e.g. "https://example.com/auth") used to build /oauth/links/{provider}/callback
	OAuthLinkReturnURL       string // optional default relative return path after OAuth link callback (default "/account?tab=security")
}

// Handler serves the core /auth/* endpoints on a pure net/http ServeMux.
type Handler struct {
	auth                     *iam.AuthService
	realmID                  string
	oauthLinkCallbackBaseURL string
	oauthLinkReturnURL       string
	mux                      *http.ServeMux
}

type sessionResponse struct {
	Token   string           `json:"token,omitempty"`
	Session domainid.Session `json:"session"`
	Account domainid.Account `json:"account"`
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
		auth:                     cfg.Auth,
		realmID:                  strings.TrimSpace(cfg.RealmID),
		oauthLinkCallbackBaseURL: strings.TrimRight(strings.TrimSpace(cfg.OAuthLinkCallbackBaseURL), "/"),
		oauthLinkReturnURL:       returnURL,
		mux:                      http.NewServeMux(),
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
		writeDecodeError(w, err)
		return
	}
	meta := middleware.RequestMetaForRequest(r)
	res, err := h.auth.Login(r.Context(), domainid.LoginInput{
		RealmID:    h.realmID,
		Identifier: body.Identifier,
		Password:   body.Password,
		TOTPCode:   body.TOTPCode,
		IP:         meta.IP,
		UserAgent:  meta.UserAgent,
		HTTPS:      meta.HTTPS || r.TLS != nil,
	})
	if err != nil {
		writeLoginError(w, err)
		return
	}
	if res.Cookie != nil {
		http.SetCookie(w, res.Cookie)
	}
	_ = httpx.WriteJSON(w, http.StatusOK, sessionResponse{
		Token:   res.Token,
		Session: res.Session,
		Account: res.Account,
	})
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	var body iam.SelfRegisterInput
	if err := httpx.DecodeJSON(w, r, 16<<10, &body); err != nil {
		writeDecodeError(w, err)
		return
	}
	meta := middleware.RequestMetaForRequest(r)
	meta.HTTPS = meta.HTTPS || r.TLS != nil
	res, err := h.auth.SelfRegister(r.Context(), h.realmID, body, meta)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	if res.Cookie != nil {
		http.SetCookie(w, res.Cookie)
	}
	_ = httpx.WriteJSON(w, http.StatusCreated, sessionResponse{
		Token:   res.Token,
		Session: res.Session,
		Account: res.Account,
	})
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	p, ok := domainid.PrincipalFrom(r.Context())
	if !ok || p.SessionID == "" {
		middleware.WriteError(w, http.StatusForbidden, "ERR_FORBIDDEN", "interactive session required")
		return
	}
	if err := h.auth.RevokeSession(r.Context(), p.RealmID, p.SessionID); err != nil && !errors.Is(err, iam.ErrSessionExpired) && !errors.Is(err, domain.ErrNotFound) {
		writeIAMError(w, err)
		return
	}
	if rm, err := h.auth.Realms().Get(r.Context(), p.RealmID); err == nil {
		https := middleware.RequestMetaForRequest(r).HTTPS || r.TLS != nil
		if cookie := h.auth.BuildLogoutCookieForContext(r.Context(), rm, https); cookie != nil {
			http.SetCookie(w, cookie)
		}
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
		writeDecodeError(w, err)
		return
	}
	meta := middleware.RequestMetaForRequest(r)
	res, err := h.auth.IssueStepUpToken(r.Context(), iam.StepUpInput{
		Principal: p,
		Method:    body.Method,
		Action:    body.Action,
		TargetID:  body.TargetID,
		Password:  body.Password,
		TOTPCode:  body.TOTPCode,
		IP:        meta.IP,
		UserAgent: meta.UserAgent,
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
		writeDecodeError(w, err)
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
		writeDecodeError(w, err)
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
		writeDecodeError(w, err)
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
		ReturnTo string `json:"return_to,omitempty"`
	}
	if err := httpx.DecodeOptionalJSON(w, r, 8<<10, &body); err != nil {
		writeDecodeError(w, err)
		return
	}
	returnTo := h.oauthLinkReturnURL
	if strings.TrimSpace(body.ReturnTo) != "" {
		clean, err := sanitizeRelativeReturnPath(body.ReturnTo)
		if err != nil {
			middleware.WriteError(w, http.StatusBadRequest, "ERR_INVALID", "invalid return_to path")
			return
		}
		returnTo = clean
	}

	meta := middleware.RequestMetaForRequest(r)
	https := meta.HTTPS || r.TLS != nil
	var callbackURL string
	if h.oauthLinkCallbackBaseURL != "" {
		callbackURL = h.oauthLinkCallbackBaseURL + "/oauth/links/" + url.PathEscape(providerID) + "/callback"
	} else {
		if meta.Authority == "" {
			middleware.WriteError(w, http.StatusBadRequest, "ERR_INVALID", "unable to determine oauth callback URL")
			return
		}
		scheme := "http"
		if https {
			scheme = "https"
		}
		prefix := "/auth"
		if idx := strings.Index(r.URL.Path, "/oauth/links/"); idx >= 0 {
			prefix = r.URL.Path[:idx]
		}
		callbackURL = scheme + "://" + meta.Authority + prefix + "/oauth/links/" + url.PathEscape(providerID) + "/callback"
	}

	authURL, state, err := h.auth.StartOAuthLink(r.Context(), p, providerID, callbackURL)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oauthLinkStateCookieName(https),
		Value:    state,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   https,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     oauthLinkReturnCookieName(https),
		Value:    url.QueryEscape(returnTo),
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   https,
		SameSite: http.SameSiteLaxMode,
	})
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]string{"auth_url": authURL})
}

func (h *Handler) handleOAuthLinkCallback(w http.ResponseWriter, r *http.Request) {
	providerID := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	meta := middleware.RequestMetaForRequest(r)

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
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			redirectErr("invalid_callback")
			return
		}
		code = r.PostFormValue("code")
		state = r.PostFormValue("state")
		oauthErr = r.PostFormValue("error")
		if idp.Kind == domainid.IdPKindApple {
			appleUser = r.PostFormValue("user")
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
		writeDecodeError(w, err)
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
	middleware.WriteError(w, status, code, msg)
}

func writeDecodeError(w http.ResponseWriter, err error) {
	if errors.Is(err, httpx.ErrBodyTooLarge) {
		middleware.WriteError(w, http.StatusRequestEntityTooLarge, "ERR_PAYLOAD_TOO_LARGE", "request body too large")
		return
	}
	middleware.WriteError(w, http.StatusBadRequest, "ERR_INVALID_JSON", "invalid request body")
}

func writeLoginError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, iam.ErrAccountLocked),
		errors.Is(err, iam.ErrAccountInactive),
		errors.Is(err, iam.ErrAccountExpired),
		errors.Is(err, iam.ErrInvalidCredentials),
		errors.Is(err, iam.ErrUnauthorized):
		middleware.WriteError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "invalid credentials")
		return
	default:
		writeIAMError(w, err)
	}
}

func writeIAMError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, iam.ErrInvalidCredentials),
		errors.Is(err, iam.ErrUnauthorized),
		errors.Is(err, iam.ErrSessionExpired),
		errors.Is(err, iam.ErrTokenExpired),
		errors.Is(err, iam.ErrRealmMismatch),
		errors.Is(err, iam.ErrSessionBindingMismatch):
		middleware.WriteError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "invalid or expired credentials")
	case errors.Is(err, iam.ErrRateLimited):
		var rl interface{ RetryAfter() time.Duration }
		if errors.As(err, &rl) {
			secs := int(rl.RetryAfter().Seconds())
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		middleware.WriteError(w, http.StatusTooManyRequests, "ERR_RATE_LIMITED", "too many requests")
	case errors.Is(err, iam.ErrRegistrationDisabled):
		middleware.WriteError(w, http.StatusForbidden, "ERR_REGISTRATION_DISABLED", "registration disabled")
	case errors.Is(err, iam.ErrTOTPEnrollmentRequired):
		middleware.WriteError(w, http.StatusForbidden, "ERR_TOTP_ENROLLMENT_REQUIRED", "totp mfa enrollment required")
	case errors.Is(err, iam.ErrStepUpRequired),
		errors.Is(err, iam.ErrStepUpTOTPRequired),
		errors.Is(err, iam.ErrStepUpInvalid):
		middleware.WriteError(w, http.StatusForbidden, "ERR_STEP_UP_REQUIRED", "step-up verification required")
	case errors.Is(err, iam.ErrForbidden),
		errors.Is(err, iam.ErrAccountLocked),
		errors.Is(err, iam.ErrAccountInactive),
		errors.Is(err, iam.ErrAccountExpired),
		errors.Is(err, iam.ErrRealmDisabled),
		errors.Is(err, iam.ErrLocalPasswordDisabled),
		errors.Is(err, iam.ErrMFADisabled),
		errors.Is(err, iam.ErrIdPDisabled),
		errors.Is(err, iam.ErrOAuthDomainDenied):
		middleware.WriteError(w, http.StatusForbidden, "ERR_FORBIDDEN", "action forbidden")
	case errors.Is(err, iam.ErrOAuthIdentityAlreadyLinked):
		middleware.WriteError(w, http.StatusConflict, "ERR_OAUTH_IDENTITY_ALREADY_LINKED", "external identity is already linked")
	case errors.Is(err, iam.ErrOAuthProviderAlreadyLinked):
		middleware.WriteError(w, http.StatusConflict, "ERR_OAUTH_PROVIDER_ALREADY_LINKED", "provider is already linked")
	case errors.Is(err, iam.ErrCannotUnlinkLastAuthMethod):
		middleware.WriteError(w, http.StatusConflict, "ERR_CANNOT_UNLINK_LAST_AUTH_METHOD", "cannot unlink the last authentication method")
	case errors.Is(err, domain.ErrConflict):
		middleware.WriteError(w, http.StatusConflict, "ERR_CONFLICT", "resource already exists")
	case errors.Is(err, iam.ErrIdPNotFound),
		errors.Is(err, iam.ErrRealmNotFound),
		errors.Is(err, domain.ErrNotFound):
		middleware.WriteError(w, http.StatusNotFound, "ERR_NOT_FOUND", "resource not found")
	case errors.Is(err, iam.ErrOAuthInvalidState):
		middleware.WriteError(w, http.StatusBadRequest, "ERR_OAUTH_INVALID_STATE", "invalid or expired oauth state")
	case errors.Is(err, iam.ErrInvalidPassword):
		middleware.WriteError(w, http.StatusBadRequest, "ERR_INVALID_PASSWORD", "password does not meet policy requirements")
	case errors.Is(err, iam.ErrInvalidToken),
		errors.Is(err, iam.ErrInvalidInvitation),
		errors.Is(err, domain.ErrInvalid):
		middleware.WriteError(w, http.StatusBadRequest, "ERR_INVALID", "invalid request")
	case errors.Is(err, iam.ErrTOTPRequired):
		middleware.WriteError(w, http.StatusUnauthorized, "ERR_TOTP_REQUIRED", "verification code required")
	case errors.Is(err, iam.ErrInvalidTOTP), errors.Is(err, iam.ErrTOTPReplayed):
		middleware.WriteError(w, http.StatusUnauthorized, "ERR_INVALID_TOTP", "verification code invalid or already used")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		middleware.WriteError(w, http.StatusServiceUnavailable, "ERR_SERVICE_UNAVAILABLE", "service unavailable")
	default:
		middleware.WriteError(w, http.StatusServiceUnavailable, "ERR_SERVICE_UNAVAILABLE", "service unavailable")
	}
}
