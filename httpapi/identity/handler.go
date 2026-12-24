// Package identity mounts standard net/http ServeMux endpoints for login, logout,
// registration, MFA enrollment/verification, Step-Up, sessions, and PATs.
package identity

import (
	"errors"
	"net/http"
	"strings"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastkit/httpx"
)

// Config configures the mountable identity HTTP handler.
type Config struct {
	RealmID string // required default realm ID
	Auth    *iam.AuthService
	CSRF    middleware.CSRFConfig
}

// Handler serves the core /auth/* endpoints on a pure net/http ServeMux.
type Handler struct {
	auth    *iam.AuthService
	realmID string
	mux     *http.ServeMux
}

// NewHandler constructs a ready-to-mount identity HTTP handler.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.Auth == nil || strings.TrimSpace(cfg.RealmID) == "" {
		return nil, errors.New("httpapi/identity: Auth and RealmID are required")
	}
	h := &Handler{
		auth:    cfg.Auth,
		realmID: strings.TrimSpace(cfg.RealmID),
		mux:     http.NewServeMux(),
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
	case errors.Is(err, iam.ErrForbidden), errors.Is(err, iam.ErrAccountLocked), errors.Is(err, iam.ErrAccountInactive), errors.Is(err, iam.ErrAccountExpired), errors.Is(err, iam.ErrRealmDisabled):
		writeErr(w, http.StatusForbidden, "ERR_FORBIDDEN", err.Error())
	case errors.Is(err, iam.ErrTOTPRequired):
		writeErr(w, http.StatusUnauthorized, "ERR_TOTP_REQUIRED", "verification code required")
	case errors.Is(err, iam.ErrInvalidTOTP), errors.Is(err, iam.ErrTOTPReplayed):
		writeErr(w, http.StatusUnauthorized, "ERR_INVALID_TOTP", "verification code invalid or already used")
	default:
		writeErr(w, http.StatusBadRequest, "ERR_INVALID", err.Error())
	}
}
