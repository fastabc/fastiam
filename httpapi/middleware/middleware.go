// Package middleware provides pure net/http authentication, RBAC/ABAC authorization,
// CSRF / same-origin protection, and Step-Up verification middleware.
package middleware

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/httpx"
	"github.com/fastabc/fastkit/netx"
)

// TargetResolver extracts a policy evaluation target from an HTTP request.
type TargetResolver func(*http.Request) (authz.EvalTarget, error)

func isAuthRejection(err error) bool {
	return errors.Is(err, iam.ErrUnauthorized) ||
		errors.Is(err, iam.ErrInvalidCredentials) ||
		errors.Is(err, iam.ErrSessionExpired) ||
		errors.Is(err, iam.ErrTokenExpired) ||
		errors.Is(err, iam.ErrInvalidToken) ||
		errors.Is(err, iam.ErrRealmMismatch) ||
		errors.Is(err, iam.ErrSessionBindingMismatch) ||
		errors.Is(err, iam.ErrAccountInactive) ||
		errors.Is(err, iam.ErrAccountLocked) ||
		errors.Is(err, iam.ErrAccountExpired) ||
		errors.Is(err, iam.ErrRealmDisabled) ||
		errors.Is(err, iam.ErrInvalidAccessToken) ||
		errors.Is(err, iam.ErrClientDisabled) ||
		errors.Is(err, iam.ErrClientNotFound) ||
		errors.Is(err, iam.ErrForbidden)
}

// Authenticate extracts and verifies Bearer, X-API-Key, or realm-scoped session cookies.
// When required is true, anonymous requests receive 401; invalid credentials receive 401;
// backend store/dependency failures receive 503.
func Authenticate(auth *iam.AuthService, allowed domainid.RealmSet, required bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if auth == nil {
				WriteError(w, http.StatusServiceUnavailable, "ERR_AUTH_UNAVAILABLE", "authentication unavailable")
				return
			}
			p, present, err := auth.AuthenticateAllowedRealms(r, allowed)
			if err != nil {
				if isAuthRejection(err) {
					WriteError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "invalid credentials")
					return
				}
				WriteError(w, http.StatusServiceUnavailable, "ERR_AUTH_UNAVAILABLE", "authentication unavailable")
				return
			}
			if !present {
				if required {
					WriteError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r.WithContext(domainid.WithPrincipal(r.Context(), p)))
		})
	}
}

// RequirePermission enforces a single permission via eng for the authenticated principal in ctx.
func RequirePermission(eng *policy.Engine, permission string, resolve TargetResolver) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := domainid.PrincipalFrom(r.Context())
			if !ok {
				WriteError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
				return
			}
			if eng == nil {
				WriteError(w, http.StatusServiceUnavailable, "ERR_POLICY_UNAVAILABLE", "policy engine unavailable")
				return
			}
			target := authz.EvalTarget{ScopeID: authz.RootScopeID}
			if resolve != nil {
				var err error
				target, err = resolve(r)
				if err != nil {
					WriteError(w, http.StatusBadRequest, "ERR_INVALID_TARGET", "invalid authorization target")
					return
				}
			}
			dec, err := eng.CheckDecision(r.Context(), authz.PolicyRequest{
				Principal:  p,
				Target:     target,
				Permission: permission,
			})
			if err != nil {
				WriteError(w, http.StatusServiceUnavailable, "ERR_POLICY_UNAVAILABLE", "policy evaluation failed")
				return
			}
			if !dec.Allowed {
				WriteError(w, http.StatusForbidden, "ERR_FORBIDDEN", "forbidden")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAny permits the request if the authenticated principal holds at least one of permissions.
func RequireAny(eng *policy.Engine, resolve TargetResolver, permissions ...string) func(http.Handler) http.Handler {
	clean := make([]string, 0, len(permissions))
	for _, perm := range permissions {
		if p := strings.TrimSpace(perm); p != "" {
			clean = append(clean, p)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(clean) == 0 {
				WriteError(w, http.StatusForbidden, "ERR_FORBIDDEN", "forbidden")
				return
			}
			p, ok := domainid.PrincipalFrom(r.Context())
			if !ok {
				WriteError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
				return
			}
			if eng == nil {
				WriteError(w, http.StatusServiceUnavailable, "ERR_POLICY_UNAVAILABLE", "policy engine unavailable")
				return
			}
			target := authz.EvalTarget{ScopeID: authz.RootScopeID}
			if resolve != nil {
				var err error
				target, err = resolve(r)
				if err != nil {
					WriteError(w, http.StatusBadRequest, "ERR_INVALID_TARGET", "invalid authorization target")
					return
				}
			}
			reqs := make([]authz.PolicyRequest, len(clean))
			for i, perm := range clean {
				reqs[i] = authz.PolicyRequest{Principal: p, Target: target, Permission: perm}
			}
			results, err := eng.CheckMany(r.Context(), reqs)
			if err != nil {
				WriteError(w, http.StatusServiceUnavailable, "ERR_POLICY_UNAVAILABLE", "policy evaluation failed")
				return
			}
			for _, allowed := range results {
				if allowed {
					next.ServeHTTP(w, r)
					return
				}
			}
			WriteError(w, http.StatusForbidden, "ERR_FORBIDDEN", "forbidden")
		})
	}
}

// CSRFConfig configures CSRF and same-origin protection for cookie-authenticated writes.
type CSRFConfig struct {
	AllowedOrigins []string
	HeaderName     string // optional double-submit header name (default: "X-CSRF-Token")
	CookieName     string // optional double-submit cookie name; when set, token match is also accepted
}

// NewCSRF validates cfg and builds a CSRF protection middleware that fails fast
// if any AllowedOrigins entry is malformed. It enforces Sec-Fetch-Site + Origin
// same-origin checks (or double-submit CSRF token) on state-changing requests
// authenticated via cookies. Pure Bearer/X-API-Key/mTLS requests are exempt.
func NewCSRF(cfg CSRFConfig) (func(http.Handler) http.Handler, error) {
	allowedOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, o := range cfg.AllowedOrigins {
		parsed, err := httpx.ParseOrigin(strings.TrimSpace(o), httpx.OriginOptions{})
		if err != nil {
			return nil, errors.New("middleware: invalid AllowedOrigins entry")
		}
		allowedOrigins[parsed.Canonical] = struct{}{}
	}
	return buildCSRF(cfg, len(cfg.AllowedOrigins) > 0, allowedOrigins), nil
}

func buildCSRF(cfg CSRFConfig, hasAllowlist bool, allowedOrigins map[string]struct{}) func(http.Handler) http.Handler {
	headerName := strings.TrimSpace(cfg.HeaderName)
	if headerName == "" {
		headerName = "X-CSRF-Token"
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isSafeMethod(r.Method) {
				next.ServeHTTP(w, r)
				return
			}
			// Exempt pure non-cookie machine/Bearer/mTLS credentials.
			if isNonCookieRequest(r) {
				next.ServeHTTP(w, r)
				return
			}
			if cfg.CookieName != "" {
				c, err := r.Cookie(cfg.CookieName)
				hdr := strings.TrimSpace(r.Header.Get(headerName))
				if err == nil && c.Value != "" && hdr != "" && cryptox.ConstantTimeEqual(c.Value, hdr) {
					next.ServeHTTP(w, r)
					return
				}
			}
			if len(r.Header.Values("Origin")) > 1 || len(r.Header.Values("Sec-Fetch-Site")) > 1 {
				WriteError(w, http.StatusForbidden, "ERR_CSRF", "ambiguous origin headers")
				return
			}
			if hasAllowlist {
				if len(allowedOrigins) == 0 {
					WriteError(w, http.StatusForbidden, "ERR_CSRF", "invalid csrf allowlist")
					return
				}
				origin := strings.TrimSpace(r.Header.Get("Origin"))
				if origin == "" {
					WriteError(w, http.StatusForbidden, "ERR_CSRF", "missing Origin header")
					return
				}
				parsed, err := httpx.ParseOrigin(origin, httpx.OriginOptions{})
				if err != nil {
					WriteError(w, http.StatusForbidden, "ERR_CSRF", "invalid Origin header")
					return
				}
				if _, ok := allowedOrigins[parsed.Canonical]; !ok {
					WriteError(w, http.StatusForbidden, "ERR_CSRF", "origin not allowed")
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
				WriteError(w, http.StatusForbidden, "ERR_CSRF", "cross-site request blocked")
				return
			}
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			if origin == "" {
				if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
					if u, err := url.Parse(ref); err == nil && u.User == nil && u.Scheme != "" && u.Host != "" {
						origin = u.Scheme + "://" + u.Host
					}
				}
			}
			if origin == "" {
				WriteError(w, http.StatusForbidden, "ERR_CSRF", "missing Origin header")
				return
			}
			parsed, err := httpx.ParseOrigin(origin, httpx.OriginOptions{})
			if err != nil {
				WriteError(w, http.StatusForbidden, "ERR_CSRF", "invalid Origin header")
				return
			}
			expectedHTTPS := RequestMetaForRequest(r).HTTPS || r.TLS != nil
			expectedScheme, defaultPort := "http", uint16(80)
			if expectedHTTPS {
				expectedScheme, defaultPort = "https", 443
			}
			if parsed.Scheme != expectedScheme {
				WriteError(w, http.StatusForbidden, "ERR_CSRF", "origin scheme mismatch")
				return
			}
			hostCandidate := strings.TrimSpace(r.Host)
			if meta := domain.RequestMetaFrom(r.Context()); meta.Authority != "" {
				hostCandidate = strings.TrimSpace(meta.Authority)
			}
			reqAuth, err := netx.ParseAuthority(hostCandidate, netx.AuthorityOptions{DefaultPort: defaultPort})
			if err != nil || parsed.Authority.Canonical != reqAuth.Canonical {
				WriteError(w, http.StatusForbidden, "ERR_CSRF", "origin host mismatch")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// StepUp requires a valid single-use step-up proof bound to the caller's session, action, and target.
func StepUp(auth *iam.AuthService, action string, targetID func(*http.Request) string, requireTOTP bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := domainid.PrincipalFrom(r.Context())
			if !ok {
				WriteError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
				return
			}
			if p.Kind != domainid.AccountKindHuman || p.CredentialKind != domainid.AuthenticatedSession || p.SessionID == "" || p.Ceiling != nil {
				WriteError(w, http.StatusForbidden, "ERR_FORBIDDEN", "interactive session required")
				return
			}
			if auth == nil {
				WriteError(w, http.StatusServiceUnavailable, "ERR_AUTH_UNAVAILABLE", "authentication unavailable")
				return
			}
			tid := ""
			if targetID != nil {
				tid = targetID(r)
			}
			proof := strings.TrimSpace(r.Header.Get(iam.StepUpHeader))
			var err error
			if requireTOTP {
				err = auth.ConsumeStepUpTokenTOTP(r.Context(), p.SessionID, p.RealmID, p.AccountID, action, tid, proof)
			} else {
				err = auth.ConsumeStepUpToken(r.Context(), p.SessionID, p.RealmID, p.AccountID, action, tid, proof)
			}
			if err != nil {
				switch {
				case errors.Is(err, iam.ErrStepUpTOTPRequired):
					WriteError(w, http.StatusForbidden, "STEP_UP_TOTP_REQUIRED", "totp step-up verification required")
				case errors.Is(err, iam.ErrStepUpRequired), errors.Is(err, iam.ErrStepUpInvalid):
					WriteError(w, http.StatusForbidden, "STEP_UP_REQUIRED", "step-up authentication required")
				case errors.Is(err, iam.ErrUnauthorized), errors.Is(err, iam.ErrSessionExpired):
					WriteError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "session expired")
				case errors.Is(err, iam.ErrForbidden):
					WriteError(w, http.StatusForbidden, "ERR_FORBIDDEN", "forbidden")
				default:
					WriteError(w, http.StatusServiceUnavailable, "ERR_AUTH_UNAVAILABLE", "step-up verification unavailable")
				}
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions || m == http.MethodTrace
}

func isNonCookieRequest(r *http.Request) bool {
	if len(r.Header.Values("Cookie")) > 0 {
		return false
	}
	if httpx.ExtractBearerToken(r) != "" || strings.TrimSpace(r.Header.Get("X-API-Key")) != "" {
		return true
	}
	return r.TLS != nil && len(r.TLS.VerifiedChains) > 0
}

// WriteError writes a standard JSON error envelope {"code": ..., "error": ...}.
func WriteError(w http.ResponseWriter, status int, code, msg string) {
	WriteErrorDetails(w, status, code, msg, nil)
}

// WriteErrorDetails writes a JSON error envelope with optional machine-readable details.
func WriteErrorDetails(w http.ResponseWriter, status int, code, msg string, details map[string]any) {
	_ = httpx.WriteJSON(w, status, struct {
		Code    string         `json:"code"`
		Error   string         `json:"error"`
		Details map[string]any `json:"details,omitempty"`
	}{Code: code, Error: msg, Details: details})
}
