// Package identity mounts standard net/http ServeMux endpoints for login, logout,
// registration, MFA enrollment/verification, Step-Up, sessions, and PATs.
package identity

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastkit/httpx"
	"github.com/fastabc/fastkit/pagex"
)

const defaultOAuthLinkReturnURL = "/account?tab=security"

// Config configures the mountable identity HTTP handler.
type Config struct {
	RealmID                  string // required default realm ID
	Auth                     *iam.AuthService
	CSRF                     middleware.CSRFConfig
	Invitations              *iam.InvitationService // optional: use the policy-bound service returned by admin.Handler.Invitations
	CookieOnly               bool                   // issue session tokens only via secure host-only cookies; independent of PAT endpoints
	EnableProfileWrite       bool
	EnablePasswordChange     bool
	DisableSelfRegister      bool // does not disable explicitly configured invitation redemption
	DisablePersonalTokens    bool
	DisableOAuthLinking      bool // omit all /auth/oauth/links* routes
	AvatarHosts              []string // exact HTTPS authorities; empty allows only preset avatars
	GeoLookup                func(ip string) *domainid.SessionGeo
	OAuthLinkCallbackBaseURL string // optional base URL up to the handler mount prefix (e.g. "https://example.com/auth") used to build /oauth/links/{provider}/callback
	OAuthLinkReturnURL       string // optional default relative return path after OAuth link callback (default "/account?tab=security")
}

// Handler serves the core /auth/* endpoints on a pure net/http ServeMux.
type Handler struct {
	auth                     *iam.AuthService
	invitations              *iam.InvitationService
	cookieOnly               bool
	disableSelfRegister      bool
	profile                  *profileOptions
	realmID                  string
	oauthLinkCallbackBaseURL string
	oauthLinkReturnURL       string
	caps                     AuthCapabilities
	mux                      *http.ServeMux
}

// Keep the immutable, non-comparable settings behind a pointer: Handler values
// remain comparable, as they were before the optional profile features.
type profileOptions struct {
	avatarHosts []string
	geoLookup   func(ip string) *domainid.SessionGeo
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
	if cfg.Invitations != nil && !cfg.Invitations.AuthorizedFor(cfg.Auth) {
		return nil, errors.New("httpapi/identity: invitation redemption requires an authorizer on the same auth service")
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
		invitations:              cfg.Invitations,
		cookieOnly:               cfg.CookieOnly,
		disableSelfRegister:      cfg.DisableSelfRegister,
		profile:                  &profileOptions{avatarHosts: append([]string(nil), cfg.AvatarHosts...), geoLookup: cfg.GeoLookup},
		realmID:                  strings.TrimSpace(cfg.RealmID),
		oauthLinkCallbackBaseURL: strings.TrimRight(strings.TrimSpace(cfg.OAuthLinkCallbackBaseURL), "/"),
		oauthLinkReturnURL:       returnURL,
		caps: AuthCapabilities{
			CookieOnly:            cfg.CookieOnly,
			ProfileWriteEnabled:   cfg.EnableProfileWrite,
			PasswordChangeEnabled: cfg.EnablePasswordChange,
			RegistrationEnabled:   !cfg.DisableSelfRegister,
			InvitationEnabled:     cfg.Invitations != nil,
			PersonalTokensEnabled: !cfg.DisablePersonalTokens,
			OAuthLinkingEnabled:   !cfg.DisableOAuthLinking,
			PasswordEnabled:       true,
			MFAEnabled:            true,
		},
		mux:                      http.NewServeMux(),
	}
	allowed := domainid.NewRealmSet(h.realmID)
	authn := middleware.Authenticate(h.auth, allowed, true)
	csrf, err := middleware.NewCSRF(cfg.CSRF)
	if err != nil {
		return nil, err
	}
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

	h.mux.Handle("GET /auth/capabilities", http.HandlerFunc(h.handleCapabilities))
	h.mux.Handle("POST /auth/login", http.HandlerFunc(h.handleLogin))
	h.mux.Handle("POST /auth/register", http.HandlerFunc(h.handleRegister))
	if cfg.Invitations != nil {
		h.mux.HandleFunc("POST /auth/invitations/register", h.handleInvitationRegister)
	}
	if cfg.EnableProfileWrite {
		h.mux.Handle("PATCH /auth/me", csrf(session(h.handleUpdateProfile)))
	}
	if cfg.EnablePasswordChange {
		h.mux.Handle("POST /auth/password/change", csrf(session(h.handleChangePassword)))
	}
	h.mux.Handle("POST /auth/logout", csrf(session(h.handleLogout)))
	h.mux.Handle("GET /auth/me", authn(http.HandlerFunc(h.handleMe)))
	h.mux.Handle("GET /auth/sessions", session(h.handleListSessions))
	h.mux.Handle("DELETE /auth/sessions", csrf(session(h.handleRevokeOtherSessions)))
	h.mux.Handle("POST /auth/sessions/revoke-others", csrf(session(h.handleRevokeOtherSessions)))
	h.mux.Handle("DELETE /auth/sessions/{id}", csrf(session(h.handleRevokeSession)))
	h.mux.Handle("POST /auth/step-up", csrf(session(h.handleStepUp)))
	h.mux.Handle("POST /auth/mfa/enroll", csrf(session(h.handleMFAEnroll)))
	h.mux.Handle("POST /auth/mfa/confirm", csrf(session(h.handleMFAConfirm)))
	h.mux.Handle("POST /auth/mfa/disable", csrf(session(h.handleMFADisable)))
	if !cfg.DisablePersonalTokens {
		h.mux.Handle("POST /auth/tokens", csrf(session(h.handleCreateToken)))
		h.mux.Handle("GET /auth/tokens", session(h.handleListTokens))
		h.mux.Handle("DELETE /auth/tokens/{id}", csrf(session(h.handleRevokeToken)))
	}
	if !cfg.DisableOAuthLinking {
		h.mux.Handle("GET /auth/oauth/links", session(h.handleListOAuthLinks))
		h.mux.Handle("POST /auth/oauth/links/{provider}/start", csrf(session(h.handleStartOAuthLink)))
		h.mux.Handle("GET /auth/oauth/links/{provider}/callback", http.HandlerFunc(h.handleOAuthLinkCallback))
		h.mux.Handle("POST /auth/oauth/links/{provider}/callback", http.HandlerFunc(h.handleOAuthLinkCallback))
		h.mux.Handle("POST /auth/oauth/links/complete", csrf(session(h.handleCompleteOAuthLink)))
		h.mux.Handle("DELETE /auth/oauth/links/{provider}", csrf(session(h.handleUnlinkOAuthIdentity)))
	}
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !h.sessionTransport(w, r) {
		return
	}
	var body struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password"`
		TOTPCode   string `json:"totp_code,omitempty"`
	}
	if err := httpx.DecodeJSON(w, r, 16<<10, &body, strictJSON); err != nil {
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
	h.writeSession(w, res, http.StatusOK)
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	if h.disableSelfRegister {
		writeIAMError(w, iam.ErrRegistrationDisabled)
		return
	}
	if !h.sessionTransport(w, r) {
		return
	}
	var body iam.SelfRegisterInput
	if err := httpx.DecodeJSON(w, r, 16<<10, &body, strictJSON); err != nil {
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
	h.writeSession(w, res, http.StatusCreated)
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

func (h *Handler) handleListSessions(w http.ResponseWriter, r *http.Request) {
	p, _ := domainid.PrincipalFrom(r.Context())
	list, err := h.auth.ListSessions(r.Context(), p.RealmID, p.AccountID)
	if err != nil {
		writeIAMError(w, err)
		return
	}
	type selfSessionView struct {
		domainid.Session
		Current bool                 `json:"current"`
		Geo     *domainid.SessionGeo `json:"geo,omitempty"`
	}
	views := make([]selfSessionView, 0, len(list))
	geoCache := make(map[string]*domainid.SessionGeo)
	for _, s := range list {
		var geo *domainid.SessionGeo
		if h.profile.geoLookup != nil {
			if ipKey := strings.TrimSpace(s.IP); ipKey != "" {
				if cached, ok := geoCache[ipKey]; ok {
					geo = cached
				} else {
					geo = h.profile.geoLookup(ipKey)
					geoCache[ipKey] = geo
				}
			}
		}
		views = append(views, selfSessionView{
			Session: s,
			Current: s.ID == p.SessionID && s.RealmID == p.RealmID,
			Geo:     geo,
		})
	}
	_ = httpx.WriteJSON(w, http.StatusOK, pagex.NewPage(views))
}

func (h *Handler) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	pwPolicy := domainid.DefaultPasswordPolicy()
	if rm, err := h.auth.Realms().Get(r.Context(), h.realmID); err == nil {
		if rm.AuthPolicy.PasswordPolicy.MinLength > 0 {
			pwPolicy = rm.AuthPolicy.PasswordPolicy
		}
	}
	type capabilitiesPayload struct {
		AuthCapabilities
		AvatarEnabled          bool                    `json:"avatar_enabled"`
		AvatarCustomURLAllowed bool                    `json:"avatar_custom_url_allowed"`
		PasswordPolicy         domainid.PasswordPolicy `json:"password_policy"`
		TokenMaxTTLDays        int                     `json:"token_max_ttl_days"`
	}
	_ = httpx.WriteJSON(w, http.StatusOK, capabilitiesPayload{
		AuthCapabilities:       h.caps,
		AvatarEnabled:          h.caps.ProfileWriteEnabled,
		AvatarCustomURLAllowed: h.profile != nil && len(h.profile.avatarHosts) > 0,
		PasswordPolicy:         pwPolicy,
		TokenMaxTTLDays:        365,
	})
}

func (h *Handler) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	revoked, err := h.auth.RevokeOtherOwnSessions(r.Context())
	if err != nil {
		writeIAMError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]int{"revoked": revoked})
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
	if err := httpx.DecodeJSON(w, r, 16<<10, &body, strictJSON); err != nil {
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
	if err := httpx.DecodeJSON(w, r, 4<<10, &body, strictJSON); err != nil {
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
	if err := httpx.DecodeJSON(w, r, 4<<10, &body, strictJSON); err != nil {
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
		Name          string   `json:"name"`
		ScopeID       string   `json:"scope_id,omitempty"`
		Permissions   []string `json:"permissions,omitempty"`
		ExpiresInDays int      `json:"expires_in_days,omitempty"`
	}
	if err := httpx.DecodeJSON(w, r, 16<<10, &body, strictJSON); err != nil {
		writeDecodeError(w, err)
		return
	}
	if body.ExpiresInDays < 0 || body.ExpiresInDays > 365 {
		writeIAMError(w, domain.ErrInvalid)
		return
	}
	var ttl time.Duration
	if body.ExpiresInDays > 0 {
		ttl = time.Duration(body.ExpiresInDays) * 24 * time.Hour
	}
	raw, cred, err := h.auth.IssuePAT(r.Context(), domainid.TokenSpec{
		RealmID:     p.RealmID,
		AccountID:   p.AccountID,
		Name:        body.Name,
		ScopeID:     body.ScopeID,
		Permissions: body.Permissions,
		TTL:         ttl,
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
	_ = httpx.WriteJSON(w, http.StatusOK, pagex.NewPage(list))
}

func (h *Handler) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if err := h.auth.RevokeOwnCredential(r.Context(), domainid.AuthenticatedPAT, r.PathValue("id")); err != nil {
		writeIAMError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
			delay := rl.RetryAfter()
			secs := int64(delay / time.Second)
			if delay%time.Second > 0 {
				secs++
			}
			w.Header().Set("Retry-After", strconv.FormatInt(max(1, secs), 10))
		}
		middleware.WriteError(w, http.StatusTooManyRequests, "ERR_RATE_LIMITED", "too many requests")
	case errors.Is(err, iam.ErrRegistrationDisabled):
		middleware.WriteError(w, http.StatusForbidden, "ERR_REGISTRATION_DISABLED", "registration disabled")
	case errors.Is(err, iam.ErrTOTPEnrollmentRequired):
		middleware.WriteError(w, http.StatusForbidden, "ERR_TOTP_ENROLLMENT_REQUIRED", "totp mfa enrollment required")
	case errors.Is(err, iam.ErrStepUpTOTPRequired):
		middleware.WriteError(w, http.StatusForbidden, "STEP_UP_TOTP_REQUIRED", "totp step-up required")
	case errors.Is(err, iam.ErrStepUpRequired),
		errors.Is(err, iam.ErrStepUpInvalid):
		middleware.WriteError(w, http.StatusForbidden, "STEP_UP_REQUIRED", "step-up verification required")
	case errors.Is(err, iam.ErrForbidden),
		errors.Is(err, iam.ErrAccountLocked),
		errors.Is(err, iam.ErrAccountInactive),
		errors.Is(err, iam.ErrAccountExpired),
		errors.Is(err, iam.ErrRealmDisabled),
		errors.Is(err, iam.ErrLocalPasswordDisabled),
		errors.Is(err, iam.ErrMFADisabled),
		errors.Is(err, iam.ErrMFARequired),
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
		errors.Is(err, iam.ErrInvalidInvitation), errors.Is(err, iam.ErrInvitationUnavailable),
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
