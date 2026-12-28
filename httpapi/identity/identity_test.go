package identity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/identity"
	httpid "github.com/fastabc/fastiam/httpapi/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastiam/store/memory"
)

// A consumer can still use a Handler value as a map key on the v0.3 API.
var _ map[httpid.Handler]struct{}

func TestIdentityHandlerLoginMeSessionTokenFlow(t *testing.T) {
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
	if _, _, err := auth.BootstrapSystemOwner(ctx, "admin@example.test", "StrongPass-2026!", "Admin"); err != nil {
		t.Fatal(err)
	}
	h, err := httpid.NewHandler(httpid.Config{RealmID: identity.SystemRealmID, Auth: auth})
	if err != nil {
		t.Fatal(err)
	}

	// POST /auth/login
	loginBody := []byte(`{"identifier":"admin@example.test","password":"StrongPass-2026!"}`)
	req := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/login", bytes.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login code=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Token   string           `json:"token"`
		Session identity.Session `json:"session"`
		Account identity.Account `json:"account"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Token == "" {
		t.Fatal("missing session token")
	}

	// GET /auth/me with Bearer token
	meReq := httptest.NewRequest(http.MethodGet, "https://iam.example.test/auth/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+out.Token)
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("me code=%d body=%s", meRec.Code, meRec.Body.String())
	}

	// POST /auth/tokens with Bearer token (CSRF exempt)
	tokReq := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/tokens", bytes.NewReader([]byte(`{"name":"ci-token"}`)))
	tokReq.Header.Set("Authorization", "Bearer "+out.Token)
	tokReq.Header.Set("Content-Type", "application/json")
	tokRec := httptest.NewRecorder()
	h.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("create token code=%d body=%s", tokRec.Code, tokRec.Body.String())
	}
}

func TestSelfServiceRequiresSessionAndOwnership(t *testing.T) {
	ctx := t.Context()
	st, err := kv.Open(kv.NewMemoryBackend())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{
		SigningKeyID: "k1", SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Hasher: password.PBKDF2Hasher{Iterations: 1000},
	})
	if err != nil {
		t.Fatal(err)
	}
	const realm = identity.SystemRealmID
	owner, _, err := auth.BootstrapSystemOwner(ctx, "owner@example.test", "StrongPass-2026!", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	login, err := auth.Login(ctx, identity.LoginInput{RealmID: realm, Identifier: owner.Email, Password: "StrongPass-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, identity.Account{ID: "other", RealmID: realm, Email: "other@example.test", Kind: identity.AccountKindHuman}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, identity.Session{ID: "other-session", RealmID: realm, AccountID: "other", TokenHash: "other-hash", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, otherPAT, err := auth.IssuePAT(ctx, identity.TokenSpec{RealmID: realm, AccountID: "other", Name: "other"})
	if err != nil {
		t.Fatal(err)
	}
	pat, ownPAT, err := auth.IssuePAT(ctx, identity.TokenSpec{RealmID: realm, AccountID: owner.ID, Name: "limited", Permissions: []string{"app:doc.read"}})
	if err != nil {
		t.Fatal(err)
	}
	passwords, err := auth.ListCredentials(ctx, realm, owner.ID, identity.CredentialTypePassword)
	if err != nil || len(passwords) != 1 {
		t.Fatalf("expected one password: %v", err)
	}
	h, err := httpid.NewHandler(httpid.Config{RealmID: realm, Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	request := func(token, method, path string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, "https://iam.example.test/auth/"+path, strings.NewReader(`{"name":"new"}`))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s %s: got %d, want %d", method, path, w.Code, want)
		}
	}
	request(pat, "GET", "me", 200)
	request(pat, "POST", "tokens", 403)
	request(pat, "GET", "tokens", 403)
	request(pat, "GET", "sessions", 403)
	request(pat, "POST", "mfa/enroll", 403)
	request(pat, "GET", "oauth/links", 403)
	request(pat, "POST", "oauth/links/github/start", 403)
	request(pat, "POST", "oauth/links/complete", 403)
	request(pat, "DELETE", "oauth/links/github", 403)
	request(login.Token, "DELETE", "sessions/other-session", 403)
	request(login.Token, "DELETE", "tokens/"+otherPAT.ID, 403)
	request(login.Token, "DELETE", "tokens/"+passwords[0].ID, 403)
	request(login.Token, "DELETE", "tokens/missing", 403)
	if s, err := st.GetSession(ctx, realm, "other-session"); err != nil || s.RevokedAt != nil {
		t.Errorf("other session changed: %v", err)
	}
	for _, id := range []string{otherPAT.ID, passwords[0].ID} {
		if c, err := st.GetCredential(ctx, realm, id); err != nil || c.RevokedAt != nil {
			t.Errorf("protected credential changed: %v", err)
		}
	}
	if creds, err := auth.ListCredentials(ctx, realm, owner.ID, identity.CredentialTypePAT); err != nil || len(creds) != 1 {
		t.Errorf("unexpected PAT issuance: count=%d err=%v", len(creds), err)
	}
	request(login.Token, "DELETE", "tokens/"+ownPAT.ID, 204)
	request(pat, "GET", "me", 401)
	request(login.Token, "DELETE", "sessions/"+login.Session.ID, 204)
	request(login.Token, "GET", "me", 401)
}

func TestIdentityHandlerOAuthLinkingAndRejectionPaths(t *testing.T) {
	ctx := t.Context()
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gh/token":
			_ = r.ParseForm()
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok_" + r.FormValue("code")})
		case "/gh/user":
			switch r.Header.Get("Authorization") {
			case "Bearer tok_owner_code":
				_ = json.NewEncoder(w).Encode(map[string]any{"id": 5001, "login": "owner-gh", "name": "Owner GH"})
			case "Bearer tok_sso_code":
				_ = json.NewEncoder(w).Encode(map[string]any{"id": 5002, "login": "sso-gh", "name": "SSO GH"})
			default:
				http.Error(w, "unauth", http.StatusUnauthorized)
			}
		case "/gh/emails":
			switch r.Header.Get("Authorization") {
			case "Bearer tok_owner_code":
				_ = json.NewEncoder(w).Encode([]map[string]any{{"email": "owner-gh@personal.test", "primary": true, "verified": true}})
			case "Bearer tok_sso_code":
				_ = json.NewEncoder(w).Encode([]map[string]any{{"email": "sso-gh@personal.test", "primary": true, "verified": true}})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer oauthSrv.Close()

	st := memory.New()
	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{
		SigningKeyID:       "k1",
		SigningSecret:      []byte("0123456789abcdef0123456789abcdef"),
		EncryptionKeyID:    "ek1",
		EncryptionKey:      bytes.Repeat([]byte{0x01}, 32),
		Hasher:             password.PBKDF2Hasher{Iterations: 1000},
		AllowLoopbackOAuth: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.BootstrapSystemOwner(ctx, "owner@example.test", "StrongPass-2026!", "Owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.IdPs().UpsertOAuthProvider(ctx, identity.SystemRealmID, iam.OAuthIdPInput{
		ID: "github", Name: "GitHub", Kind: identity.IdPKindGitHub, Enabled: true, AutoRegister: true,
		Config: iam.OAuthIdPConfig{
			ClientID: "gh_cid", ClientSecret: "gh_sec",
			AuthURL: oauthSrv.URL + "/gh/auth", TokenURL: oauthSrv.URL + "/gh/token",
			UserInfoURL: oauthSrv.URL + "/gh/user", GitHubEmailsURL: oauthSrv.URL + "/gh/emails",
		},
	}); err != nil {
		t.Fatal(err)
	}
	h, err := httpid.NewHandler(httpid.Config{RealmID: identity.SystemRealmID, Auth: auth})
	if err != nil {
		t.Fatal(err)
	}

	login, err := auth.Login(ctx, identity.LoginInput{RealmID: identity.SystemRealmID, Identifier: "owner@example.test", Password: "StrongPass-2026!", HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}

	// 1. GET /auth/oauth/links lists GitHub with no linked identities yet.
	listReq := httptest.NewRequest(http.MethodGet, "https://iam.example.test/auth/oauth/links", nil)
	listReq.Header.Set("Authorization", "Bearer "+login.Token)
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list oauth links: %d %s", listRec.Code, listRec.Body.String())
	}
	var links iam.OAuthAccountLinks
	if err := json.Unmarshal(listRec.Body.Bytes(), &links); err != nil || len(links.Providers) != 1 || len(links.Identities) != 0 {
		t.Fatalf("unexpected links response: %+v err=%v", links, err)
	}

	// 2. Reject open-redirect return_to.
	for _, bad := range []string{"https://evil.example/steal", "//evil.example/steal", "/ok#frag"} {
		badReq := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/oauth/links/github/start", strings.NewReader(`{"return_to":"`+bad+`"}`))
		badReq.Header.Set("Authorization", "Bearer "+login.Token)
		badReq.Header.Set("Content-Type", "application/json")
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("bad return_to %q: got %d, want 400", bad, badRec.Code)
		}
	}

	// 3. Start OAuth link -> sets state cookie and returns auth_url.
	startReq := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/oauth/links/github/start", strings.NewReader(`{"return_to":"/account?tab=security"}`))
	startReq.Header.Set("Authorization", "Bearer "+login.Token)
	startReq.Header.Set("Content-Type", "application/json")
	startRec := httptest.NewRecorder()
	h.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusOK {
		t.Fatalf("start oauth link: %d %s", startRec.Code, startRec.Body.String())
	}
	var startResp struct {
		AuthURL string `json:"auth_url"`
	}
	if err := json.Unmarshal(startRec.Body.Bytes(), &startResp); err != nil || startResp.AuthURL == "" {
		t.Fatalf("invalid start response: %s", startRec.Body.String())
	}
	parsedAuth, err := url.Parse(startResp.AuthURL)
	if err != nil || parsedAuth.Query().Get("state") == "" {
		t.Fatalf("missing state in auth_url: %s", startResp.AuthURL)
	}
	state := parsedAuth.Query().Get("state")

	// Callback without state cookie must fail with invalid_state in fragment.
	noCookieCB := httptest.NewRequest(http.MethodGet, "https://iam.example.test/auth/oauth/links/github/callback?code=owner_code&state="+url.QueryEscape(state), nil)
	noCookieRec := httptest.NewRecorder()
	h.ServeHTTP(noCookieRec, noCookieCB)
	if noCookieRec.Code != http.StatusSeeOther || !strings.Contains(noCookieRec.Header().Get("Location"), "oauth_link_error=invalid_state") {
		t.Fatalf("missing state cookie callback: %d loc=%s", noCookieRec.Code, noCookieRec.Header().Get("Location"))
	}

	// Callback WITH matching state cookie succeeds and redirects with single-use fragment ticket.
	cbReq := httptest.NewRequest(http.MethodGet, "https://iam.example.test/auth/oauth/links/github/callback?code=owner_code&state="+url.QueryEscape(state), nil)
	// A host may attach only a request ID; direct TLS still determines cookie transport.
	cbReq = cbReq.WithContext(domain.WithRequestMeta(cbReq.Context(), domain.RequestMeta{RequestID: "callback-1"}))
	for _, c := range startRec.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusSeeOther {
		t.Fatalf("callback code=%d body=%s", cbRec.Code, cbRec.Body.String())
	}
	loc, err := url.Parse(cbRec.Header().Get("Location"))
	if err != nil || loc.Path != "/account" || loc.RawQuery != "tab=security" {
		t.Fatalf("unexpected callback redirect: %s", cbRec.Header().Get("Location"))
	}
	frag, _ := url.ParseQuery(loc.Fragment)
	ticket := frag.Get("oauth_link_ticket")
	if ticket == "" || frag.Get("oauth_provider") != "github" {
		t.Fatalf("missing ticket in callback fragment: %s", loc.Fragment)
	}

	// 4. Complete OAuth link with authenticated session.
	compReq := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/oauth/links/complete", strings.NewReader(`{"ticket":"`+ticket+`"}`))
	compReq.Header.Set("Authorization", "Bearer "+login.Token)
	compReq.Header.Set("Content-Type", "application/json")
	compRec := httptest.NewRecorder()
	h.ServeHTTP(compRec, compReq)
	if compRec.Code != http.StatusOK {
		t.Fatalf("complete oauth link: %d %s", compRec.Code, compRec.Body.String())
	}

	// 5. Duplicate start on same provider returns 409 ERR_OAUTH_PROVIDER_ALREADY_LINKED.
	dupReq := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/oauth/links/github/start", nil)
	dupReq.Header.Set("Authorization", "Bearer "+login.Token)
	dupRec := httptest.NewRecorder()
	h.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusConflict || !strings.Contains(dupRec.Body.String(), "ERR_OAUTH_PROVIDER_ALREADY_LINKED") {
		t.Fatalf("duplicate provider start: %d %s", dupRec.Code, dupRec.Body.String())
	}

	// 6. Unlink succeeds because owner has a local password.
	delReq := httptest.NewRequest(http.MethodDelete, "https://iam.example.test/auth/oauth/links/github", nil)
	delReq.Header.Set("Authorization", "Bearer "+login.Token)
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("unlink github: %d %s", delRec.Code, delRec.Body.String())
	}

	// 7. Passwordless OAuth-only account gets 409 ERR_CANNOT_UNLINK_LAST_AUTH_METHOD.
	_, ssoState, err := auth.StartOAuth(ctx, identity.SystemRealmID, "github", "https://iam.example.test/auth/oauth/github/callback")
	if err != nil {
		t.Fatal(err)
	}
	ssoExch, err := auth.HandleOAuthCallback(ctx, identity.SystemRealmID, "github", "sso_code", ssoState, "")
	if err != nil {
		t.Fatal(err)
	}
	ssoSess, _, err := auth.ExchangeOAuthCode(ctx, identity.SystemRealmID, ssoExch, "127.0.0.1", "ua", true)
	if err != nil {
		t.Fatal(err)
	}
	ssoDel := httptest.NewRequest(http.MethodDelete, "https://iam.example.test/auth/oauth/links/github", nil)
	ssoDel.Header.Set("Authorization", "Bearer "+ssoSess.Token)
	ssoDelRec := httptest.NewRecorder()
	h.ServeHTTP(ssoDelRec, ssoDel)
	if ssoDelRec.Code != http.StatusConflict || !strings.Contains(ssoDelRec.Body.String(), "ERR_CANNOT_UNLINK_LAST_AUTH_METHOD") {
		t.Fatalf("unlink last auth method: %d %s", ssoDelRec.Code, ssoDelRec.Body.String())
	}
}
