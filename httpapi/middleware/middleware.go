// Package middleware provides pure net/http authentication, RBAC/ABAC authorization,
// CSRF / same-origin protection, and Step-Up verification middleware.
package middleware

import (
	"net/http"
	"net/url"
	"strings"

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

// Authenticate extracts and verifies Bearer, X-API-Key, or realm-scoped session cookies.
// When required is true, anonymous requests receive 401; invalid credentials always receive 401.
func Authenticate(auth *iam.AuthService, allowed domainid.RealmSet, required bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if auth == nil {
				writeError(w, http.StatusServiceUnavailable, "ERR_AUTH_UNAVAILABLE", "authentication unavailable")
				return
			}
			p, present, err := auth.AuthenticateAllowedRealms(r, allowed)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "invalid credentials")
				return
			}
			if !present {
				if required {
					writeError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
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
				writeError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
				return
			}
			if eng == nil {
				writeError(w, http.StatusServiceUnavailable, "ERR_POLICY_UNAVAILABLE", "policy engine unavailable")
				return
			}
			target := authz.EvalTarget{ScopeID: authz.RootScopeID}
			if resolve != nil {
				var err error
				target, err = resolve(r)
				if err != nil {
					writeError(w, http.StatusBadRequest, "ERR_INVALID_TARGET", "invalid authorization target")
					return
				}
			}
			dec, err := eng.CheckDecision(r.Context(), authz.PolicyRequest{
				Principal:  p,
				Target:     target,
				Permission: permission,
			})
			if err != nil {
				writeError(w, http.StatusServiceUnavailable, "ERR_POLICY_UNAVAILABLE", "policy evaluation failed")
				return
			}
			if !dec.Allowed {
				writeError(w, http.StatusForbidden, "ERR_FORBIDDEN", "forbidden")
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
				writeError(w, http.StatusForbidden, "ERR_FORBIDDEN", "forbidden")
				return
			}
			p, ok := domainid.PrincipalFrom(r.Context())
			if !ok {
				writeError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "authentication required")
				return
			}
			if eng == nil {
				writeError(w, http.StatusServiceUnavailable, "ERR_POLICY_UNAVAILABLE", "policy engine unavailable")
				return
			}
			target := authz.EvalTarget{ScopeID: authz.RootScopeID}
			if resolve != nil {
				var err error
				target, err = resolve(r)
				if err != nil {
					writeError(w, http.StatusBadRequest, "ERR_INVALID_TARGET", "invalid authorization target")
					return
				}
			}
			reqs := make([]authz.PolicyRequest, len(clean))
			for i, perm := range clean {
				reqs[i] = authz.PolicyRequest{Principal: p, Target: target, Permission: perm}
			}
			results, err := eng.CheckMany(r.Context(), reqs)
			if err != nil {
				writeError(w, http.StatusServiceUnavailable, "ERR_POLICY_UNAVAILABLE", "policy evaluation failed")
				return
			}
			for _, allowed := range results {
				if allowed {
					next.ServeHTTP(w, r)
					return
				}
			}
			writeError(w, http.StatusForbidden, "ERR_FORBIDDEN", "forbidden")
		})
	}
}

// CSRFConfig configures CSRF and same-origin protection for cookie-authenticated writes.
type CSRFConfig struct {
	AllowedOrigins []string
	HeaderName     string // optional double-submit header name (default: "X-CSRF-Token")
	CookieName     string // optional double-submit cookie name; when set, token match is also accepted
}

// CSRF enforces Sec-Fetch-Site + Origin same-origin checks (or double-submit CSRF token) on
// state-changing requests authenticated via cookies. Pure Bearer/X-API-Key/mTLS requests are exempt.
func CSRF(cfg CSRFConfig) func(http.Handler) http.Handler {
	headerName := strings.TrimSpace(cfg.HeaderName)
	if headerName == "" {
		headerName = "X-CSRF-Token"
	}
	allowedOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, o := range cfg.AllowedOrigins {
		if parsed, err := httpx.ParseOrigin(strings.TrimSpace(o), httpx.OriginOptions{}); err == nil {
			allowedOrigins[parsed.Canonical] = struct{}{}
		}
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
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeError(w, http.StatusForbidden, "ERR_CSRF", "cross-site request blocked")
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
				writeError(w, http.StatusForbidden, "ERR_CSRF", "missing Origin header")
				return
			}
			parsed, err := httpx.ParseOrigin(origin, httpx.OriginOptions{})
			if err != nil {
				writeError(w, http.StatusForbidden, "ERR_CSRF", "invalid Origin header")
				return
			}
			if len(allowedOrigins) > 0 {
				if _, ok := allowedOrigins[parsed.Canonical]; !ok {
					writeError(w, http.StatusForbidden, "ERR_CSRF", "origin not allowed")
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			defaultPort := uint16(80)
			if parsed.Scheme == "https" {
				defaultPort = 443
			}
			reqAuth, err := netx.ParseAuthority(strings.TrimSpace(r.Host), netx.AuthorityOptions{DefaultPort: defaultPort})
			if err != nil || parsed.Authority.Canonical != reqAuth.Canonical {
				writeError(w, http.StatusForbidden, "ERR_CSRF", "origin host mismatch")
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
			if !ok || p.SessionID == "" {
				writeError(w, http.StatusUnauthorized, "ERR_UNAUTHORIZED", "interactive session required")
				return
			}
			if auth == nil {
				writeError(w, http.StatusServiceUnavailable, "ERR_AUTH_UNAVAILABLE", "authentication unavailable")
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
				writeError(w, http.StatusForbidden, "ERR_STEP_UP_REQUIRED", err.Error())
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

func writeError(w http.ResponseWriter, status int, code, msg string) {
	_ = httpx.WriteJSON(w, status, struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}{Code: code, Error: msg})
}
