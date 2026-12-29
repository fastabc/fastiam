package identity

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/httpx"
)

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
	providerID := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	var body struct {
		ReturnTo string `json:"return_to,omitempty"`
	}
	if err := httpx.DecodeOptionalJSON(w, r, 8<<10, &body, strictJSON); err != nil {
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
	https := middleware.RequestMetaForRequest(r).HTTPS || r.TLS != nil

	returnTo := h.oauthLinkReturnURL
	if c, err := r.Cookie(oauthLinkReturnCookieName(https)); err == nil {
		if decoded, uerr := url.QueryUnescape(c.Value); uerr == nil {
			if clean, serr := sanitizeRelativeReturnPath(decoded); serr == nil && clean != "" {
				returnTo = clean
			}
		}
	}

	// Always clear transient OAuth link cookies.
	for _, name := range []string{oauthLinkStateCookieName(https), oauthLinkReturnCookieName(https)} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   https,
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
		c, err := r.Cookie(oauthLinkStateCookieName(https))
		if err != nil || state == "" || !cryptox.ConstantTimeEqual(c.Value, state) {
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
	if err := httpx.DecodeJSON(w, r, 8<<10, &body, strictJSON); err != nil {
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
	if err := h.auth.UnlinkOAuthIdentity(r.Context(), p, strings.ToLower(strings.TrimSpace(r.PathValue("provider")))); err != nil {
		writeIAMError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
