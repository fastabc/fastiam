package middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store/memory"
)

func TestCSRFAndAuthMiddlewareR3(t *testing.T) {
	csrf, err := middleware.NewCSRF(middleware.CSRFConfig{CookieName: "csrf_tok"})
	if err != nil {
		t.Fatal(err)
	}
	okHandler := csrf(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Cookie POST with Sec-Fetch-Site: cross-site MUST be blocked (R3).
	rCross := httptest.NewRequest(http.MethodPost, "https://app.example.test/api/x", nil)
	rCross.AddCookie(&http.Cookie{Name: "__Host-iam_default_session", Value: "abc"})
	rCross.Header.Set("Sec-Fetch-Site", "cross-site")
	rCross.Header.Set("Origin", "https://evil.example.test")
	rec := httptest.NewRecorder()
	okHandler.ServeHTTP(rec, rCross)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site cookie POST expected 403, got %d", rec.Code)
	}

	// Same-origin cookie POST MUST pass.
	rSame := httptest.NewRequest(http.MethodPost, "https://app.example.test/api/x", nil)
	rSame.Host = "app.example.test"
	rSame.AddCookie(&http.Cookie{Name: "__Host-iam_default_session", Value: "abc"})
	rSame.Header.Set("Sec-Fetch-Site", "same-origin")
	rSame.Header.Set("Origin", "https://app.example.test")
	rec2 := httptest.NewRecorder()
	okHandler.ServeHTTP(rec2, rSame)
	if rec2.Code != http.StatusOK {
		t.Fatalf("same-origin cookie POST expected 200, got %d", rec2.Code)
	}

	// Pure Bearer POST without cookies MUST be exempt from CSRF.
	rBearer := httptest.NewRequest(http.MethodPost, "https://app.example.test/api/x", nil)
	rBearer.Header.Set("Authorization", "Bearer tok_123")
	rec3 := httptest.NewRecorder()
	okHandler.ServeHTTP(rec3, rBearer)
	if rec3.Code != http.StatusOK {
		t.Fatalf("pure bearer POST expected 200, got %d", rec3.Code)
	}

	// Authenticate + RequirePermission + RequireAny end-to-end.
	ctx := context.Background()
	st := memory.New()
	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{
		SigningKeyID:  "k1",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Hasher:        password.PBKDF2Hasher{Iterations: 1000},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Realms().EnsureSystemRealm(ctx, ""); err != nil {
		t.Fatal(err)
	}
	owner, _, err := auth.BootstrapSystemOwner(ctx, "owner@example.test", "StrongPass-2026!", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	res, err := auth.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "StrongPass-2026!", HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	eng := policy.NewEngine(st, nil)
	chain := middleware.Authenticate(auth, domainid.NewRealmSet(domainid.SystemRealmID), true)(
		middleware.RequireAny(eng, nil, "app:doc.read", "iam:accounts.read")(
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
		),
	)
	req := httptest.NewRequest(http.MethodGet, "https://app.example.test/me", nil)
	req.Header.Set("Authorization", "Bearer "+res.Token)
	rec4 := httptest.NewRecorder()
	chain.ServeHTTP(rec4, req)
	if rec4.Code != http.StatusNoContent {
		t.Fatalf("authorized request expected 204, got %d body=%s", rec4.Code, rec4.Body.String())
	}
	_ = time.Second
	_ = authz.RootScopeID
}

func TestCSRFOriginValidation(t *testing.T) {
	okNext := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	defaultCSRF, err := middleware.NewCSRF(middleware.CSRFConfig{})
	if err != nil {
		t.Fatal(err)
	}
	handler := defaultCSRF(okNext)

	for _, tc := range []struct {
		name     string
		host     string
		origin   string
		referer  string
		wantCode int
	}{
		{"same_origin_default_https_port", "app.example.test", "https://App.Example.Test:443", "", http.StatusOK},
		{"host_explicit_default_port", "app.example.test:443", "https://app.example.test", "", http.StatusOK},
		{"ipv6_default_port", "[::1]", "https://[::1]:443", "", http.StatusOK},
		{"cross_port_rejected", "app.example.test", "https://app.example.test:8443", "", http.StatusForbidden},
		{"trailing_dot_host_mismatch", "app.example.test.", "https://app.example.test", "", http.StatusForbidden},
		{"origin_with_path_rejected", "app.example.test", "https://app.example.test/evil", "", http.StatusForbidden},
		{"origin_with_userinfo_rejected", "app.example.test", "https://user@app.example.test", "", http.StatusForbidden},
		{"origin_opaque_null_rejected", "app.example.test", "null", "", http.StatusForbidden},
		{"origin_wildcard_rejected", "app.example.test", "https://*.example.test", "", http.StatusForbidden},
		{"origin_numeric_alias_rejected", "127.0.0.1", "https://127.1", "", http.StatusForbidden},
		{"referer_with_userinfo_rejected", "app.example.test", "", "https://user:pass@app.example.test/page", http.StatusForbidden},
		{"referer_same_origin_accepted", "app.example.test", "", "https://app.example.test/page", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "https://app.example.test/api/x", nil)
			r.Host = tc.host
			r.AddCookie(&http.Cookie{Name: "__Host-iam_default_session", Value: "abc"})
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.referer != "" {
				r.Header.Set("Referer", tc.referer)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			if rec.Code != tc.wantCode {
				t.Fatalf("host=%q origin=%q referer=%q: got %d, want %d (body=%s)",
					tc.host, tc.origin, tc.referer, rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}

	// Explicit AllowedOrigins canonicalizes default ports and rejects malformed or unlisted entries.
	if _, err := middleware.NewCSRF(middleware.CSRFConfig{
		AllowedOrigins: []string{"https://App.Example.Test:443", "https://bad.example.test/path"},
	}); err == nil {
		t.Fatal("NewCSRF accepted malformed AllowedOrigins entry")
	}
	allowMW, err := middleware.NewCSRF(middleware.CSRFConfig{
		AllowedOrigins: []string{"https://App.Example.Test:443"},
	})
	if err != nil {
		t.Fatal(err)
	}
	allowHandler := allowMW(okNext)

	rAllowed := httptest.NewRequest(http.MethodPost, "https://api.example.test/api/x", nil)
	rAllowed.AddCookie(&http.Cookie{Name: "__Host-iam_default_session", Value: "abc"})
	rAllowed.Header.Set("Origin", "https://app.example.test")
	rec := httptest.NewRecorder()
	allowHandler.ServeHTTP(rec, rAllowed)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed canonical origin expected 200, got %d", rec.Code)
	}

	rUnlisted := httptest.NewRequest(http.MethodPost, "https://api.example.test/api/x", nil)
	rUnlisted.AddCookie(&http.Cookie{Name: "__Host-iam_default_session", Value: "abc"})
	rUnlisted.Header.Set("Origin", "https://bad.example.test")
	rec2 := httptest.NewRecorder()
	allowHandler.ServeHTTP(rec2, rUnlisted)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("unlisted AllowedOrigins entry must not be admitted, got %d", rec2.Code)
	}
}
