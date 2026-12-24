package iam_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/ldap"
	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/authkit/totp"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
	storage "github.com/fastabc/fastiam/store"
)

type mockOAuthServer struct {
	srv           *httptest.Server
	mu            sync.Mutex
	lastChallenge string
	verifyPKCE    bool
	userInfoJSON  string
}

func newMockOAuthServer(t *testing.T, verifyPKCE bool, userInfoJSON string) *mockOAuthServer {
	t.Helper()
	m := &mockOAuthServer{verifyPKCE: verifyPKCE, userInfoJSON: userInfoJSON}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = r.ParseForm()
			m.mu.Lock()
			ch, check := m.lastChallenge, m.verifyPKCE
			m.mu.Unlock()
			if check && !oauth2.VerifyPKCE(r.FormValue("code_verifier"), ch) {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok_ok"}`))
		case "/userinfo":
			m.mu.Lock()
			body := m.userInfoJSON
			m.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockOAuthServer) setUserInfo(body string) {
	m.mu.Lock()
	m.userInfoJSON = body
	m.mu.Unlock()
}

func (m *mockOAuthServer) recordChallenge(authURL string) string {
	u, _ := url.Parse(authURL)
	ch := u.Query().Get("code_challenge")
	m.mu.Lock()
	m.lastChallenge = ch
	m.mu.Unlock()
	return ch
}

func (m *mockOAuthServer) cfg(allowedDomains ...string) identity.OAuthIdPConfig {
	return identity.OAuthIdPConfig{
		ClientID: "rp_client", ClientSecret: "rp_secret", Issuer: "https://idp.corp.example",
		AuthURL: m.srv.URL + "/authorize", TokenURL: m.srv.URL + "/token", UserInfoURL: m.srv.URL + "/userinfo",
		AllowedDomains: allowedDomains,
	}
}

func TestOAuth2PKCEFlowPoliciesAndEmailLinkConfirmation(t *testing.T) {
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) { cfg.AllowLoopbackOAuth = true })
	ctx := f.ctx
	f.ensureSystemRealm()
	f.createRealm("app", "scope_app", []string{"app:items.read"}, true)

	idp := newMockOAuthServer(t, true, `{"sub":"oidc_user_1","email":"oauthuser@example.com","email_verified":true,"name":"OAuth Alice"}`)
	if _, err := f.svc.IdPs().UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "corp-oidc", Kind: domainid.IdPKindOIDC, Enabled: true, AutoRegister: true, Config: idp.cfg(),
	}); err != nil {
		t.Fatal(err)
	}

	// Forged exchange code fails immediately.
	if _, _, err := f.svc.ExchangeOAuthCode(ctx, "app", "forged_subject_code", "127.0.0.1", "ua", true); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("forged code: %v", err)
	}

	// StartOAuth -> HandleOAuthCallback -> ExchangeOAuthCode + replay & cross-realm rejections.
	authURL, state, err := f.svc.StartOAuth(ctx, "app", "corp-oidc", "http://127.0.0.1:8080/callback")
	if err != nil {
		t.Fatal(err)
	}
	parsedAuth, _ := url.Parse(authURL)
	if idp.recordChallenge(authURL) == "" || parsedAuth.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("missing PKCE S256: %s", authURL)
	}
	exch, err := f.svc.HandleOAuthCallback(ctx, "app", "corp-oidc", "auth_code_1", state, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.HandleOAuthCallback(ctx, "app", "corp-oidc", "auth_code_1", state, ""); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("state replay: %v", err)
	}
	if _, _, err := f.svc.ExchangeOAuthCode(ctx, domainid.SystemRealmID, exch, "127.0.0.1", "ua", true); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("cross-realm exchange: %v", err)
	}
	res, prof, err := f.svc.ExchangeOAuthCode(ctx, "app", exch, "127.0.0.1", "ua", true)
	if err != nil || res.Token == "" || prof.Subject != "oidc_user_1" || res.Account.Email != "oauthuser@example.com" {
		t.Fatalf("ExchangeOAuthCode: res=%+v prof=%+v err=%v", res, prof, err)
	}
	if _, _, err := f.svc.ExchangeOAuthCode(ctx, "app", exch, "127.0.0.1", "ua", true); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("exchange replay: %v", err)
	}

	// Email collision requires ConfirmOAuthLink with password; linkCode cannot redeem a session.
	localRes, err := f.svc.SelfRegister(ctx, "app", identity.SelfRegisterInput{Email: "local@example.com", Password: "LocalPassword-2026!"}, domain.RequestMeta{})
	if err != nil {
		t.Fatal(err)
	}
	idp.setUserInfo(`{"sub":"oidc_user_collision","email":"local@example.com","email_verified":true,"name":"OAuth Alice"}`)
	u2, st2, _ := f.svc.StartOAuth(ctx, "app", "corp-oidc", "http://127.0.0.1:8080/callback")
	idp.recordChallenge(u2)
	linkCode, err := f.svc.HandleOAuthCallback(ctx, "app", "corp-oidc", "auth_code_2", st2, "")
	if !errors.Is(err, identity.ErrEmailLinkConfirmationRequired) || linkCode == "" {
		t.Fatalf("collision link code: %q err=%v", linkCode, err)
	}
	if _, _, err := f.svc.ExchangeOAuthCode(ctx, "app", linkCode, "127.0.0.1", "ua", true); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("link code as exchange: %v", err)
	}
	principal, _, _ := f.svc.AuthenticateSession(ctx, "app", localRes.Token)
	if err := f.svc.ConfirmOAuthLink(ctx, principal, linkCode, "LocalPassword-2026!", ""); err != nil {
		t.Fatal(err)
	}
	u3, st3, _ := f.svc.StartOAuth(ctx, "app", "corp-oidc", "http://127.0.0.1:8080/callback")
	idp.recordChallenge(u3)
	exch3, err := f.svc.HandleOAuthCallback(ctx, "app", "corp-oidc", "auth_code_3", st3, "")
	if err != nil {
		t.Fatal(err)
	}
	if res3, _, err := f.svc.ExchangeOAuthCode(ctx, "app", exch3, "127.0.0.1", "ua", true); err != nil || res3.Account.ID != localRes.Account.ID {
		t.Fatalf("linked OAuth login: %+v err=%v", res3.Account, err)
	}

	// OAuth policy guards: AllowedDomains, AutoRegister=false, and unverified empty email -> *.oauth.invalid.
	_, _ = f.svc.IdPs().UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "oidc-restricted", Kind: domainid.IdPKindOIDC, Enabled: true, AutoRegister: false, Config: idp.cfg("allowed.corp"),
	})
	idp.setUserInfo(`{"sub":"u_denied","email":"bob@other.org","email_verified":true}`)
	uD, stD, _ := f.svc.StartOAuth(ctx, "app", "oidc-restricted", "http://127.0.0.1:8080/cb")
	idp.recordChallenge(uD)
	if _, err := f.svc.HandleOAuthCallback(ctx, "app", "oidc-restricted", "c1", stD, ""); !errors.Is(err, identity.ErrOAuthDomainDenied) {
		t.Fatalf("domain denied: %v", err)
	}
	idp.setUserInfo(`{"sub":"u_unreg","email":"bob@allowed.corp","email_verified":true}`)
	uU, stU, _ := f.svc.StartOAuth(ctx, "app", "oidc-restricted", "http://127.0.0.1:8080/cb")
	idp.recordChallenge(uU)
	if _, err := f.svc.HandleOAuthCallback(ctx, "app", "oidc-restricted", "c2", stU, ""); !errors.Is(err, identity.ErrOAuthUserNotFound) {
		t.Fatalf("AutoRegister=false: %v", err)
	}
	idp.setUserInfo(`{"sub":"WeChat/User#42"}`)
	uW, stW, _ := f.svc.StartOAuth(ctx, "app", "corp-oidc", "http://127.0.0.1:8080/cb")
	idp.recordChallenge(uW)
	exchW, err := f.svc.HandleOAuthCallback(ctx, "app", "corp-oidc", "c3", stW, "")
	if err != nil {
		t.Fatal(err)
	}
	if resW, _, err := f.svc.ExchangeOAuthCode(ctx, "app", exchW, "127.0.0.1", "ua", true); err != nil || !strings.HasSuffix(resW.Account.Email, ".oauth.invalid") {
		t.Fatalf("unverified oauth email: %+v err=%v", resW.Account, err)
	}
}

func TestOAuthTwoStageMFAChallengeTypoRateLimitAndRecovery(t *testing.T) {
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) { cfg.AllowLoopbackOAuth = true })
	ctx := f.ctx
	f.ensureSystemRealm()
	f.createRealm("app", "scope_app", []string{"app:items.read"}, false)

	idp := newMockOAuthServer(t, true, `{"sub":"mfa_user_1","email":"mfa@example.com","email_verified":true,"name":"MFA Alice"}`)
	if _, err := f.svc.IdPs().UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "corp-oidc", Kind: domainid.IdPKindOIDC, Enabled: true, AutoRegister: true, Config: idp.cfg(),
	}); err != nil {
		t.Fatal(err)
	}

	nextChallenge := func(code, ip, ua string) (string, *identity.OAuthMFAChallengeError) {
		t.Helper()
		u, st, err := f.svc.StartOAuth(ctx, "app", "corp-oidc", "http://127.0.0.1:8080/callback")
		if err != nil {
			t.Fatal(err)
		}
		idp.recordChallenge(u)
		exch, err := f.svc.HandleOAuthCallback(ctx, "app", "corp-oidc", code, st, "")
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = f.svc.ExchangeOAuthCode(ctx, "app", exch, ip, ua, true)
		var ce *identity.OAuthMFAChallengeError
		if !errors.Is(err, identity.ErrTOTPRequired) || !errors.As(err, &ce) {
			t.Fatalf("expected *OAuthMFAChallengeError, got %v", err)
		}
		return exch, ce
	}

	// Provision initial account and enroll TOTP.
	u0, st0, _ := f.svc.StartOAuth(ctx, "app", "corp-oidc", "http://127.0.0.1:8080/callback")
	idp.recordChallenge(u0)
	exch0, _ := f.svc.HandleOAuthCallback(ctx, "app", "corp-oidc", "auth_init", st0, "")
	initRes, _, err := f.svc.ExchangeOAuthCode(ctx, "app", exch0, "198.51.100.1", "TestUA", true)
	if err != nil {
		t.Fatal(err)
	}
	setup, _ := f.svc.SetupTOTP(ctx, "app", initRes.Account.ID)
	enrollCode, _ := totp.GenerateCode(setup.Secret, f.now)
	enRes, err := f.svc.EnableTOTP(ctx, "app", initRes.Account.ID, setup.Secret, enrollCode)
	if err != nil || len(enRes.RecoveryCodes) != 8 {
		t.Fatalf("EnableTOTP: %+v err=%v", enRes, err)
	}

	// 1. Two-stage challenge: oauth_code consumed, cross-realm fails, typo preserves token, valid code completes, replay fails.
	exch1, chal1 := nextChallenge("auth_mfa_1", "198.51.100.2", "TestUA")
	if !strings.HasPrefix(chal1.ChallengeToken, "iam_omfa_") {
		t.Fatalf("bad challenge token prefix: %q", chal1.ChallengeToken)
	}
	if _, _, err := f.svc.ExchangeOAuthCode(ctx, "app", exch1, "198.51.100.2", "TestUA", true); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("consumed oauth_code replay: %v", err)
	}
	if _, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, domainid.SystemRealmID, chal1.ChallengeToken, enrollCode, "198.51.100.2", "TestUA", true); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("cross-realm challenge: %v", err)
	}
	wrongCode := "000000"
	if wrongCode == enrollCode {
		wrongCode = "999999"
	}
	if _, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chal1.ChallengeToken, wrongCode, "198.51.100.2", "TestUA", true); !errors.Is(err, identity.ErrInvalidTOTP) {
		t.Fatalf("typo attempt: %v", err)
	}
	if res1, prof1, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chal1.ChallengeToken, enrollCode, "198.51.100.2", "TestUA", true); err != nil || res1.Token == "" || prof1.Subject != "mfa_user_1" {
		t.Fatalf("VerifyOAuthMFAChallenge: res=%+v prof=%+v err=%v", res1, prof1, err)
	}
	if _, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chal1.ChallengeToken, enrollCode, "198.51.100.2", "TestUA", true); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("consumed challenge replay: %v", err)
	}

	// 2. Same-step TOTP replay rejected with ErrTOTPReplayed.
	_, chalReplay := nextChallenge("auth_mfa_replay", "198.51.100.3", "TestUA")
	if _, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chalReplay.ChallengeToken, enrollCode, "198.51.100.3", "TestUA", true); !errors.Is(err, identity.ErrTOTPReplayed) {
		t.Fatalf("same-step replay: %v", err)
	}

	// 3. 5 wrong attempts invalidate challenge, return ErrRateLimited, and record login_events.
	f.now = f.now.Add(30 * time.Second)
	freshCode, _ := totp.GenerateCode(setup.Secret, f.now)
	bad5 := "123456"
	if bad5 == freshCode {
		bad5 = "654321"
	}
	_, chalBrute := nextChallenge("auth_mfa_brute", "198.51.100.4", "BruteUA")
	for i := range 4 {
		if _, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chalBrute.ChallengeToken, bad5, "198.51.100.4", "BruteUA", true); !errors.Is(err, identity.ErrInvalidTOTP) {
			t.Fatalf("brute %d: %v", i+1, err)
		}
	}
	if _, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chalBrute.ChallengeToken, bad5, "198.51.100.4", "BruteUA", true); !errors.Is(err, identity.ErrRateLimited) {
		t.Fatalf("5th brute: %v", err)
	}
	if _, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chalBrute.ChallengeToken, freshCode, "198.51.100.4", "BruteUA", true); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("post-brute valid code: %v", err)
	}
	evPage, err := f.st.PageLoginEvents(ctx, storage.LoginEventFilter{RealmID: "app", AccountID: initRes.Account.ID, Result: domainaudit.LoginOutcomeFailure})
	if err != nil {
		t.Fatal(err)
	}
	rateLimited, invalidCount := false, 0
	for _, ev := range evPage.Items {
		if ev.IP == "198.51.100.4" {
			if ev.FailureReason == "rate_limited" {
				rateLimited = true
			} else if ev.FailureReason == "invalid_totp" {
				invalidCount++
			}
		}
	}
	if !rateLimited || invalidCount != 4 {
		t.Fatalf("brute login events: invalid=%d rateLimited=%v", invalidCount, rateLimited)
	}

	// 4. Recovery code works once, reuse fails, and expired (>3m) challenge rejected.
	_, chalRec := nextChallenge("auth_mfa_rec", "198.51.100.5", "TestUA")
	if resRec, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chalRec.ChallengeToken, enRes.RecoveryCodes[0], "198.51.100.5", "TestUA", true); err != nil || resRec.Token == "" {
		t.Fatalf("recovery challenge: %v", err)
	}
	_, chalRec2 := nextChallenge("auth_mfa_rec2", "198.51.100.5", "TestUA")
	if _, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chalRec2.ChallengeToken, enRes.RecoveryCodes[0], "198.51.100.5", "TestUA", true); !errors.Is(err, identity.ErrInvalidTOTP) {
		t.Fatalf("reused recovery: %v", err)
	}
	f.now = f.now.Add(4 * time.Minute)
	expCode, _ := totp.GenerateCode(setup.Secret, f.now)
	if _, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chalRec2.ChallengeToken, expCode, "198.51.100.5", "TestUA", true); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("expired challenge: %v", err)
	}
}

func TestLDAPMockFallbackLoginAndTestConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveMockLDAP(conn)
		}
	}()

	f := newAuthFixture(t, func(cfg *identity.AuthConfig) { cfg.AllowLoopbackLDAP = true })
	ctx := f.ctx
	f.ensureSystemRealm()
	if _, err := f.svc.IdPs().UpsertLDAPProvider(ctx, domainid.SystemRealmID, identity.LDAPIdPInput{
		ID: "corp-ad", Enabled: true, AutoRegister: true,
		Config: ldap.Config{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, BaseDN: "dc=corp,dc=local", BindDN: "cn=svc,dc=corp,dc=local", BindPassword: "svc-secret"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.IdPs().TestLDAPConnection(ctx, domainid.SystemRealmID, "corp-ad"); err != nil {
		t.Fatalf("TestLDAPConnection: %v", err)
	}
	res, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: "alice@corp.local", Password: "AliceLDAPPass!", IP: "10.0.0.9", HTTPS: true})
	if err != nil || res.Account.Email != "alice@corp.local" || res.Account.LastLoginMethod != "ldap" {
		t.Fatalf("LDAP login: %+v err=%v", res.Account, err)
	}
	if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: "alice@corp.local", Password: "WrongPass!", IP: "10.0.0.9"}); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("bad LDAP pass: %v", err)
	}
}

func TestOIDCServerAuthCodePKCEConsentRevokeAndGuards(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	owner := f.bootstrapOwner("admin@fastdash.local", "AdminPass-2026!", "System Admin")
	loginRes, _ := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "AdminPass-2026!"})
	principal, _, _ := f.svc.AuthenticateSession(ctx, domainid.SystemRealmID, loginRes.Token)

	oidc := identity.NewOIDCServer(f.svc)
	doc := oidc.DiscoveryDocument("https://iam.example.com", domainid.SystemRealmID)
	if doc.Issuer != "https://iam.example.com/api/v1/realms/system" ||
		doc.AuthorizationEndpoint != "https://iam.example.com/api/v1/realms/system/auth/oauth2/authorize" ||
		doc.TokenEndpoint != "https://iam.example.com/api/v1/realms/system/auth/oauth2/token" ||
		doc.UserInfoEndpoint != "https://iam.example.com/api/v1/realms/system/auth/oauth2/userinfo" ||
		doc.RevocationEndpoint != "https://iam.example.com/api/v1/realms/system/auth/oauth2/revoke" {
		t.Fatalf("DiscoveryDocument: %+v", doc)
	}

	// The metadata is a host authorization-server template, not an OP
	// configuration. Retain the host paths and advertise only supported grants
	// and built-in account-information scopes.
	metadata, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(metadata, &fields); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"response_types_supported":              `["code"]`,
		"grant_types_supported":                 `["authorization_code"]`,
		"code_challenge_methods_supported":      `["S256"]`,
		"token_endpoint_auth_methods_supported": `["client_secret_post","client_secret_basic","none"]`,
		"scopes_supported":                      `["profile","email"]`,
	} {
		if got := string(fields[key]); got != want {
			t.Errorf("metadata %s = %s, want %s", key, got, want)
		}
	}
	for _, key := range []string{"subject_types_supported", "id_token_signing_alg_values_supported", "jwks_uri"} {
		if _, ok := fields[key]; ok {
			t.Errorf("OAuth metadata must not advertise unsupported OP capability %q", key)
		}
	}

	// Confidential client requiring PKCE + error guards.
	cli, secret, err := f.svc.Clients().CreateClient(ctx, domainid.ClientSpec{
		RealmID: domainid.SystemRealmID,
		Name:    "Portal Web", Kind: domainid.ClientKindWeb, RequirePKCE: true,
		RedirectURIs: []string{"https://portal.example.com/cb"}, AllowedScopes: []string{"openid", "profile", "email"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pkce, _ := oauth2.GeneratePKCE()
	if _, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{GrantType: "client_credentials"}); !errors.Is(err, identity.ErrUnsupportedGrantType) {
		t.Fatalf("unsupported grant: %v", err)
	}
	if _, err := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, principal, identity.AuthorizeRequest{ClientID: cli.ID, RedirectURI: "https://evil.example.com/cb"}); !errors.Is(err, identity.ErrInvalidRedirectURI) {
		t.Fatalf("invalid redirect: %v", err)
	}
	if _, err := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, principal, identity.AuthorizeRequest{ClientID: cli.ID, RedirectURI: "https://portal.example.com/cb", Scope: "openid email", State: "st1"}); !errors.Is(err, identity.ErrPKCERequired) {
		t.Fatalf("missing PKCE: %v", err)
	}
	if _, err := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, principal, identity.AuthorizeRequest{
		ClientID: cli.ID, RedirectURI: "https://portal.example.com/cb", Scope: "openid admin_all", CodeChallenge: pkce.Challenge, CodeChallengeMethod: "S256",
	}); !errors.Is(err, identity.ErrInvalidScope) {
		t.Fatalf("invalid scope: %v", err)
	}

	issueCode := func(clientID, redirURI, scope string) string {
		t.Helper()
		c, err := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, principal, identity.AuthorizeRequest{
			ClientID: clientID, RedirectURI: redirURI, Scope: scope, State: "st1", CodeChallenge: pkce.Challenge, CodeChallengeMethod: "S256",
		})
		if err != nil {
			t.Fatal(err)
		}
		r, err := oidc.CompleteAuthorization(ctx, domainid.SystemRealmID, principal, c.ConsentToken, true)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(r)
		if u.Query().Get("state") != "st1" {
			t.Fatalf("redirect missing state: %s", r)
		}
		return u.Query().Get("code")
	}

	// Wrong verifier fails; wrong secret fails before code consumption; valid exchange succeeds; replay fails.
	badVerCode := issueCode(cli.ID, "https://portal.example.com/cb", "openid")
	if _, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", Code: badVerCode, RedirectURI: "https://portal.example.com/cb",
		ClientID: cli.ID, ClientSecret: secret, CodeVerifier: "wrong-verifier-00000000000000000000000000000000",
	}); !errors.Is(err, identity.ErrInvalidCodeVerifier) {
		t.Fatalf("wrong verifier: %v", err)
	}
	authCode := issueCode(cli.ID, "https://portal.example.com/cb", "openid email")
	if _, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", Code: authCode, RedirectURI: "https://portal.example.com/cb",
		ClientID: cli.ID, ClientSecret: "wrong-secret", CodeVerifier: pkce.Verifier,
	}); !errors.Is(err, identity.ErrInvalidClientSecret) {
		t.Fatalf("wrong secret: %v", err)
	}
	tokRes, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", Code: authCode, RedirectURI: "https://portal.example.com/cb",
		ClientID: cli.ID, ClientSecret: secret, CodeVerifier: pkce.Verifier,
	})
	if err != nil || tokRes.AccessToken == "" {
		t.Fatalf("ExchangeCode failed: %v", err)
	}
	// Retain existing client scopes without promising a local OIDC ID token.
	// The actual exchange is an OAuth access-token response, and the internal
	// account key is not serialized into it.
	exchange, err := json.Marshal(tokRes)
	if err != nil {
		t.Fatal(err)
	}
	var tokenFields map[string]json.RawMessage
	if err := json.Unmarshal(exchange, &tokenFields); err != nil {
		t.Fatal(err)
	}
	if len(tokenFields) != 4 || string(tokenFields["token_type"]) != `"Bearer"` ||
		string(tokenFields["scope"]) != `"openid email"` ||
		string(tokenFields["expires_in"]) != "900" || len(tokenFields["access_token"]) == 0 {
		t.Fatal("unexpected OAuth access-token response contract")
	}
	if _, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", Code: authCode, RedirectURI: "https://portal.example.com/cb",
		ClientID: cli.ID, ClientSecret: secret, CodeVerifier: pkce.Verifier,
	}); !errors.Is(err, identity.ErrInvalidGrant) {
		t.Fatalf("code replay: %v", err)
	}
	if ui, err := oidc.UserInfo(ctx, domainid.SystemRealmID, tokRes.AccessToken); err != nil || ui.Subject != owner.ID || ui.Email != owner.Email || ui.Name != "" {
		t.Fatalf("UserInfo email-only: %+v err=%v", ui, err)
	}
	// Rotating client secret bumps revision and invalidates access token.
	if _, _, err := f.svc.Clients().RotateSecret(ctx, domainid.SystemRealmID, cli.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.UserInfo(ctx, domainid.SystemRealmID, tokRes.AccessToken); !errors.Is(err, identity.ErrInvalidAccessToken) {
		t.Fatalf("post-rotation UserInfo: %v", err)
	}

	// Public SPA consent denial, full profile+email UserInfo, RevokeAccessToken, and RFC 7009 silent revoke.
	spa, _, _ := f.svc.Clients().CreateClient(ctx, domainid.ClientSpec{
		RealmID: domainid.SystemRealmID,
		Name:    "My SPA", Kind: domainid.ClientKindSPA,
		RedirectURIs: []string{"http://127.0.0.1:3000/cb"}, AllowedScopes: []string{"openid", "profile", "email"},
	})
	cDeny, _ := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, principal, identity.AuthorizeRequest{
		ClientID: spa.ID, RedirectURI: "http://127.0.0.1:3000/cb", State: "deny", CodeChallenge: pkce.Challenge, CodeChallengeMethod: "S256",
	})
	if denyRedir, err := oidc.CompleteAuthorization(ctx, domainid.SystemRealmID, principal, cDeny.ConsentToken, false); err != nil || !strings.Contains(denyRedir, "error=access_denied") {
		t.Fatalf("consent deny: %q err=%v", denyRedir, err)
	}
	spaCode := issueCode(spa.ID, "http://127.0.0.1:3000/cb", "openid profile email")
	spaTok, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", Code: spaCode, RedirectURI: "http://127.0.0.1:3000/cb", ClientID: spa.ID, CodeVerifier: pkce.Verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ui, err := oidc.UserInfo(ctx, domainid.SystemRealmID, spaTok.AccessToken); err != nil || ui.Name != "System Admin" || ui.Email != owner.Email {
		t.Fatalf("SPA UserInfo: %+v err=%v", ui, err)
	}
	if err := oidc.RevokeAccessToken(ctx, domainid.SystemRealmID, spaTok.AccessToken); err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.UserInfo(ctx, domainid.SystemRealmID, spaTok.AccessToken); !errors.Is(err, identity.ErrInvalidAccessToken) {
		t.Fatalf("revoked SPA token: %v", err)
	}
	if err := oidc.RevokeAccessToken(ctx, domainid.SystemRealmID, "not-a-valid-token"); err != nil {
		t.Fatalf("RFC 7009 silent revoke: %v", err)
	}
}

func TestInvitationServiceRegisterAcceptRoleDigestReissueAndGuards(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	owner := f.bootstrapOwner("admin@fastdash.local", "AdminPass-2026!", "Admin")
	f.createRealm("acme", "org_acme", []string{"docs:pages.read"}, false)
	_ = f.st.UpsertRole(ctx, authz.PolicyRole{ID: "role_reader", RealmID: "acme", ScopeID: "org_acme", Name: "Reader", Rules: map[string]authz.Effect{"docs:pages.read": authz.EffectAllow}})
	_ = f.st.UpsertRole(ctx, authz.PolicyRole{ID: "role_editor", RealmID: "acme", ScopeID: "org_acme", Name: "Editor", Rules: map[string]authz.Effect{"docs:pages.read": authz.EffectAllow}})

	invSvc := identity.NewInvitationService(f.svc)
	adminCtx := domainid.WithPrincipal(ctx, domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: owner.ID, SessionID: "sess_admin", Kind: domainid.AccountKindHuman, CredentialKind: domainid.AuthenticatedSession})

	// Validation, authorizer, self-invite, and role-cycle guards.
	if _, _, err := invSvc.Create(ctx, domainid.InvitationSpec{RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("missing principal: %v", err)
	}
	denySvc := identity.NewInvitationService(f.svc).WithAuthorizer(func(context.Context, storage.Store, domainid.Principal, string, string, string) error {
		return identity.ErrForbidden
	})
	if _, _, err := denySvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme"}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("custom authorizer: %v", err)
	}
	for _, bad := range []domainid.InvitationSpec{
		{RealmID: "BAD!", ScopeID: "root"},
		{RealmID: "system", ScopeID: "root", Email: "not-an-email"},
		{RealmID: "system", ScopeID: "root", Email: "a@b.c", MaxUses: 2},
		{RealmID: "system", ScopeID: "root", Email: "a@b.c", AccountID: "acc_1"},
		{RealmID: "system", ScopeID: "root", TTL: 31 * 24 * time.Hour},
	} {
		if _, _, err := invSvc.Create(adminCtx, bad); !errors.Is(err, identity.ErrInvalidInvitation) {
			t.Errorf("bad invite %+v: %v", bad, err)
		}
	}
	if _, err := invSvc.List(adminCtx, storage.InvitationFilter{RealmID: "system", Status: "bogus"}); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("bad status: %v", err)
	}
	if _, _, err := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, AccountID: owner.ID}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("self-invite: %v", err)
	}
	_ = f.st.UpsertRole(ctx, authz.PolicyRole{ID: "r_cyc_a", RealmID: "acme", ScopeID: "org_acme", Name: "A", InheritsFrom: "r_cyc_b", Rules: map[string]authz.Effect{"docs:pages.read": authz.EffectAllow}})
	_ = f.st.UpsertRole(ctx, authz.PolicyRole{ID: "r_cyc_b", RealmID: "acme", ScopeID: "org_acme", Name: "B", InheritsFrom: "r_cyc_a", Rules: map[string]authz.Effect{"docs:pages.read": authz.EffectAllow}})
	if _, _, err := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme", RoleID: "r_cyc_a"}); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("role cycle: %v", err)
	}

	// Email-bound registration + wrong email + 5-way concurrent redemption.
	inv, proof, err := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme", Email: "invitee@acme.test", RoleID: "role_reader", TTL: time.Hour})
	if err != nil || inv.TokenHash != "" || proof == "" {
		t.Fatalf("Create: inv=%+v proof=%q err=%v", inv, proof, err)
	}
	if _, err := invSvc.Register(ctx, "acme", identity.InvitationRegisterInput{Token: proof, Email: "wrong@acme.test", Password: "InviteePass-2026!"}, domain.RequestMeta{}); !errors.Is(err, identity.ErrInvitationUnavailable) {
		t.Fatalf("wrong email: %v", err)
	}
	var wg sync.WaitGroup
	var successes atomic.Int32
	var regResult identity.InvitationRegisterResult
	var resMu sync.Mutex
	for range 5 {
		wg.Go(func() {
			r, e := invSvc.Register(ctx, "acme", identity.InvitationRegisterInput{
				Token: proof, Email: "invitee@acme.test", DisplayName: "Invitee", Password: "InviteePass-2026!",
			}, domain.RequestMeta{IP: "198.51.100.20", HTTPS: true})
			if e == nil {
				successes.Add(1)
				resMu.Lock()
				regResult = r
				resMu.Unlock()
			} else if !errors.Is(e, identity.ErrInvitationUnavailable) && !errors.Is(e, domain.ErrConflict) {
				t.Errorf("concurrent register: %v", e)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 || regResult.Binding == nil || regResult.Binding.RoleID != "role_reader" {
		t.Fatalf("concurrent register: successes=%d res=%+v", successes.Load(), regResult)
	}

	// Targeted invite + RoleDigest invalidation on role mutation + Reissue + Accept.
	inv2, proof2, err := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme", AccountID: regResult.Account.ID, RoleID: "role_editor"})
	if err != nil {
		t.Fatal(err)
	}
	_ = f.st.UpsertRole(ctx, authz.PolicyRole{ID: "role_editor", RealmID: "acme", ScopeID: "org_acme", Name: "Editor+", Rules: map[string]authz.Effect{"docs:pages.read": authz.EffectAllow, "docs:pages.write": authz.EffectAllow}})
	inviteeCtx := domainid.WithPrincipal(ctx, domainid.Principal{RealmID: "acme", AccountID: regResult.Account.ID, SessionID: regResult.Session.ID, Kind: domainid.AccountKindHuman, CredentialKind: domainid.AuthenticatedSession})
	if _, err := invSvc.Accept(inviteeCtx, proof2); !errors.Is(err, identity.ErrInvitationUnavailable) {
		t.Fatalf("tampered role digest: %v", err)
	}
	reissued, proof3, err := invSvc.Reissue(adminCtx, "acme", inv2.ID)
	if err != nil || reissued.ID == inv2.ID {
		t.Fatalf("Reissue: %+v err=%v", reissued, err)
	}
	if _, err := invSvc.Accept(inviteeCtx, proof2); !errors.Is(err, identity.ErrInvitationUnavailable) {
		t.Fatalf("old proof after reissue: %v", err)
	}
	if bnd, err := invSvc.Accept(inviteeCtx, proof3); err != nil || bnd == nil || bnd.RoleID != "role_editor" {
		t.Fatalf("Accept reissued: %+v err=%v", bnd, err)
	}

	// Open invite without email rejected, email-bound omitted email inherited, List + Revoke (no existence oracle).
	inv3, proof4, err := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme", MaxUses: 5})
	if err != nil || proof4 == "" {
		t.Fatal(err)
	}
	if _, err := invSvc.Register(ctx, "acme", identity.InvitationRegisterInput{Token: proof4, DisplayName: "No Email", Password: "InviteePass-2026!"}, domain.RequestMeta{}); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("open invite no email: %v", err)
	}
	_, proofBound, _ := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme", Email: "bound-omit@acme.test", RoleID: "role_reader"})
	if boundRes, err := invSvc.Register(ctx, "acme", identity.InvitationRegisterInput{Token: proofBound, DisplayName: "Bound", Password: "InviteePass-2026!"}, domain.RequestMeta{IP: "198.51.100.21", HTTPS: true}); err != nil || boundRes.Account.Email != "bound-omit@acme.test" {
		t.Fatalf("bound omit email: %+v err=%v", boundRes, err)
	}
	if page, err := invSvc.List(adminCtx, storage.InvitationFilter{RealmID: "acme"}); err != nil || page.Total < 5 {
		t.Fatalf("List: total=%d err=%v", page.Total, err)
	}
	if err := invSvc.Revoke(adminCtx, "acme", inv3.ID); err != nil {
		t.Fatal(err)
	}
	for _, em := range []string{"afterrevoke@acme.test", ""} {
		if _, err := invSvc.Register(ctx, "acme", identity.InvitationRegisterInput{Token: proof4, Email: em, Password: "InviteePass-2026!"}, domain.RequestMeta{}); !errors.Is(err, identity.ErrInvitationUnavailable) {
			t.Fatalf("post-revoke register (%q): %v", em, err)
		}
	}
}

func TestCheckLastSystemAdminDirectAndNestedGroups(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	owner1 := f.bootstrapOwner("owner1@fastdash.local", "OwnerPass-2026!", "Owner 1")

	if err := identity.CheckLastSystemAdminExcludingGroup(ctx, f.st, "grp_none", ""); err != nil {
		t.Fatalf("CheckLastSystemAdminExcludingGroup: %v", err)
	}
	if err := identity.CheckLastSystemAdmin(ctx, f.st, owner1.ID, ""); !errors.Is(err, identity.ErrLastSystemAdmin) {
		t.Fatalf("sole owner: %v", err)
	}

	// Expiring owner does not satisfy permanent last-admin protection.
	exp := f.now.Add(24 * time.Hour)
	_ = f.st.CreateAccount(ctx, domainid.Account{ID: "acc_temp", RealmID: domainid.SystemRealmID, Kind: domainid.AccountKindHuman, Email: "temp@fastdash.local", DisplayName: "Temp", AdminState: domainid.AccountAdminEnabled, ExpiresAt: &exp})
	_ = f.st.CreateBinding(ctx, authz.PolicyBinding{ID: "bnd_temp", ScopeID: authz.RootScopeID, RealmID: domainid.SystemRealmID, SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_temp", RoleID: domainid.SystemOwnerRoleID})
	if err := identity.CheckLastSystemAdminAt(ctx, f.st, owner1.ID, "", "", "", f.now); !errors.Is(err, identity.ErrLastSystemAdmin) {
		t.Fatalf("expiring owner: %v", err)
	}

	// Permanent owner2 via nested child group satisfies protection, then becomes protected once owner1 binding is removed.
	_ = f.st.CreateAccount(ctx, domainid.Account{ID: "acc_owner2", RealmID: domainid.SystemRealmID, Kind: domainid.AccountKindHuman, Email: "owner2@fastdash.local", DisplayName: "Owner 2", AdminState: domainid.AccountAdminEnabled})
	_ = f.st.CreateGroup(ctx, domainid.Group{ID: "grp_root_admins", RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, Name: "Root Admins"})
	_ = f.st.CreateGroup(ctx, domainid.Group{ID: "grp_sre", RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, ParentID: "grp_root_admins", Name: "SRE", MemberIDs: []string{"acc_owner2"}})
	_ = f.st.CreateBinding(ctx, authz.PolicyBinding{ID: "bnd_grp_owners", ScopeID: authz.RootScopeID, RealmID: domainid.SystemRealmID, SubjectType: authz.SubjectTypeGroup, SubjectID: "grp_root_admins", RoleID: domainid.SystemOwnerRoleID})
	if err := identity.CheckLastSystemAdminAt(ctx, f.st, owner1.ID, "", "", "", f.now); err != nil {
		t.Fatalf("nested group owner: %v", err)
	}

	allBnd, _ := f.st.ListBindingsByScopes(ctx, domainid.SystemRealmID, []string{authz.RootScopeID})
	for _, b := range allBnd {
		if b.SubjectType == authz.SubjectTypeAccount && b.SubjectID == owner1.ID {
			_ = f.st.DeleteBinding(ctx, b.ID)
		}
	}
	if err := identity.CheckLastSystemAdminAt(ctx, f.st, "", "", "grp_sre", "", f.now); !errors.Is(err, identity.ErrLastSystemAdmin) {
		t.Fatalf("deleting last admin child group: %v", err)
	}
	if err := identity.CheckLastSystemAdminAt(ctx, f.st, "", "", "grp_sre", "acc_owner2", f.now); !errors.Is(err, identity.ErrLastSystemAdmin) {
		t.Fatalf("removing last admin from child group: %v", err)
	}

	// Conditional role_system_owner does not satisfy unconditional protection.
	ownerRole, _ := f.st.GetRole(ctx, domainid.SystemOwnerRoleID)
	ownerRole.ConditionJSON = `{"op":"eq","field":"env.ip","value":"10.0.0.1"}`
	_ = f.st.UpsertRole(ctx, ownerRole)
	if err := identity.CheckLastSystemAdminAt(ctx, f.st, "", "", "", "", f.now); !errors.Is(err, identity.ErrLastSystemAdmin) {
		t.Fatalf("conditional owner role: %v", err)
	}
}

// --- Minimal Mock LDAPv3 BER responder ---

func serveMockLDAP(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		tag, payload, err := readBER(r)
		if err != nil || tag != 0x30 {
			return
		}
		br := bytes.NewReader(payload)
		_, idBytes, err := readBER(br)
		if err != nil {
			return
		}
		msgID := decodeBERInt(idBytes)
		opTag, opBody, err := readBER(br)
		if err != nil {
			return
		}
		switch opTag {
		case 0x60:
			or := bytes.NewReader(opBody)
			_, _, _ = readBER(or)
			_, dnBytes, _ := readBER(or)
			_, pwBytes, _ := readBER(or)
			code, diag := 49, "invalid credentials"
			if (string(dnBytes) == "cn=svc,dc=corp,dc=local" && string(pwBytes) == "svc-secret") ||
				(string(dnBytes) == "uid=alice,ou=users,dc=corp,dc=local" && string(pwBytes) == "AliceLDAPPass!") {
				code, diag = 0, ""
			}
			sendLDAPRes(conn, msgID, 0x61, code, diag)
		case 0x63:
			if bytes.Contains(opBody, []byte("alice")) {
				var attrs, entry, msg bytes.Buffer
				for _, kv := range [][2]string{{"mail", "alice@corp.local"}, {"cn", "Alice Corp"}, {"entryUUID", "11111111-2222-3333-4444-555555555555"}} {
					attrs.Write(wrapBER(0x30, append(berStr(kv[0]), wrapBER(0x31, berStr(kv[1]))...)))
				}
				entry.Write(berStr("uid=alice,ou=users,dc=corp,dc=local"))
				entry.Write(wrapBER(0x30, attrs.Bytes()))
				msg.Write(berInt(msgID))
				msg.Write(wrapBER(0x64, entry.Bytes()))
				_, _ = conn.Write(wrapBER(0x30, msg.Bytes()))
			}
			sendLDAPRes(conn, msgID, 0x65, 0, "")
		}
	}
}

func sendLDAPRes(conn net.Conn, msgID int, opTag byte, code int, diag string) {
	var body, msg bytes.Buffer
	body.Write(wrapBER(0x0a, encodeBERInt(code)))
	body.Write(berStr(""))
	body.Write(berStr(diag))
	msg.Write(berInt(msgID))
	msg.Write(wrapBER(opTag, body.Bytes()))
	_, _ = conn.Write(wrapBER(0x30, msg.Bytes()))
}

func wrapBER(tag byte, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(tag)
	if n := len(payload); n < 0x80 {
		buf.WriteByte(byte(n))
	} else {
		var lb []byte
		for t := n; t > 0; t >>= 8 {
			lb = append([]byte{byte(t & 0xff)}, lb...)
		}
		buf.WriteByte(byte(0x80 | len(lb)))
		buf.Write(lb)
	}
	buf.Write(payload)
	return buf.Bytes()
}

func berInt(v int) []byte    { return wrapBER(0x02, encodeBERInt(v)) }
func berStr(s string) []byte { return wrapBER(0x04, []byte(s)) }

func encodeBERInt(v int) []byte {
	if v == 0 {
		return []byte{0}
	}
	var out []byte
	for ; v > 0; v >>= 8 {
		out = append([]byte{byte(v & 0xff)}, out...)
	}
	if out[0]&0x80 != 0 {
		out = append([]byte{0}, out...)
	}
	return out
}

func decodeBERInt(b []byte) (v int) {
	for _, c := range b {
		v = (v << 8) | int(c)
	}
	return v
}

func readBER(r interface{ Read([]byte) (int, error) }) (byte, []byte, error) {
	readExact := func(n int) ([]byte, error) {
		buf := make([]byte, n)
		for off := 0; off < n; {
			k, err := r.Read(buf[off:])
			if err != nil {
				return nil, err
			}
			off += k
		}
		return buf, nil
	}
	hdr, err := readExact(2)
	if err != nil {
		return 0, nil, err
	}
	length := int(hdr[1])
	if length&0x80 != 0 {
		lb, err := readExact(length & 0x7f)
		if err != nil {
			return 0, nil, err
		}
		length = decodeBERInt(lb)
	}
	buf, err := readExact(length)
	return hdr[0], buf, err
}

type invitationAuditSink func(context.Context, domainaudit.Event)

func (fn invitationAuditSink) OnAuditEvent(ctx context.Context, ev domainaudit.Event) { fn(ctx, ev) }

func TestInvitationAuditSinkReadsCommittedSource(t *testing.T) {
	f := newAuthFixture(t)
	ctx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
	defer cancel()
	owner := f.bootstrapOwner("owner@example.test", "Owner-Test-2026!", "Owner")
	admin := domainid.WithPrincipal(ctx, domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: owner.ID, SessionID: "sess_admin", Kind: domainid.AccountKindHuman, CredentialKind: domainid.AuthenticatedSession})
	svc := identity.NewInvitationService(f.svc)
	var seen []string
	var actions []string
	f.svc.Audit().AddSink(invitationAuditSink(func(ctx context.Context, ev domainaudit.Event) {
		if ev.ResourceType != "invitation" {
			return
		}
		inv, err := f.st.GetInvitation(ctx, ev.RealmID, ev.ResourceID)
		if err != nil || inv.ID != ev.ResourceID || ev.ID == "" || ev.Result != domainaudit.OutcomeSuccess {
			t.Errorf("source was not committed at sink: %+v, %v", ev, err)
		}
		if ev.ActorID != owner.ID || ev.ScopeID != authz.RootScopeID || ev.RealmID != domainid.SystemRealmID {
			t.Fatalf("unexpected scope/actor for %s", ev.Action)
		}
		if ev.Action == domainaudit.ActionInvitationRevoke && inv.Status != domainid.InvitationRevoked {
			t.Fatal("revoke observer saw uncommitted state")
		}
		actions = append(actions, ev.Action)
		seen = append(seen, inv.ID)
	}))
	inv, _, err := svc.Create(admin, domainid.InvitationSpec{RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, Email: "invitee@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	next, _, err := svc.Reissue(admin, domainid.SystemRealmID, inv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(admin, domainid.SystemRealmID, next.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(admin, domainid.SystemRealmID, next.ID); err == nil {
		t.Fatal("duplicate revoke unexpectedly accepted")
	}
	wantActions := strings.Join([]string{domainaudit.ActionInvitationCreate, domainaudit.ActionInvitationReissue, domainaudit.ActionInvitationRevoke}, ",")
	if strings.Join(actions, ",") != wantActions || len(seen) != 3 || seen[0] != inv.ID || seen[1] != next.ID || seen[2] != next.ID {
		t.Fatalf("wrong commit notifications %v", seen)
	}
}
