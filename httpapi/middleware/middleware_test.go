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
	csrf := middleware.CSRF(middleware.CSRFConfig{CookieName: "csrf_tok"})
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
		SigningSecret: "0123456789abcdef0123456789abcdef",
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
