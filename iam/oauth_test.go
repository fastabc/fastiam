package iam_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/authkit/totp"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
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

type afterVerifyHasher struct {
	password.Hasher
	after func()
}

func (h *afterVerifyHasher) Verify(raw, encoded string) bool {
	ok := h.Hasher.Verify(raw, encoded)
	if h.after != nil {
		f := h.after
		h.after = nil
		f()
	}
	return ok
}

func TestOAuth2PKCEFlowPoliciesAndEmailLinkConfirmation(t *testing.T) {
	hasher := &afterVerifyHasher{}
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) {
		cfg.AllowLoopbackOAuth = true
		hasher.Hasher = cfg.Hasher
		cfg.Hasher = hasher
	})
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
	// Verification may take time: a completed password policy change must govern the link write.
	setPasswordPolicy := func(enabled bool) {
		t.Helper()
		rm, err := f.svc.Realms().Get(ctx, "app")
		if err != nil {
			t.Fatal(err)
		}
		rm.AuthPolicy.PasswordLoginEnabled = enabled
		if _, err := f.svc.Realms().UpdateRealm(ctx, rm); err != nil {
			t.Fatal(err)
		}
	}
	hasher.after = func() { setPasswordPolicy(false) }
	if err := f.svc.ConfirmOAuthLink(ctx, principal, linkCode, "LocalPassword-2026!", ""); !errors.Is(err, identity.ErrUnauthorized) {
		t.Fatalf("link following changed realm policy: %v", err)
	}
	setPasswordPolicy(true)
	linkURL, stateAgain, err := f.svc.StartOAuth(ctx, "app", "corp-oidc", "http://127.0.0.1:8080/callback")
	if err != nil {
		t.Fatal(err)
	}
	idp.recordChallenge(linkURL)
	linkCode, err = f.svc.HandleOAuthCallback(ctx, "app", "corp-oidc", "auth_code_again", stateAgain, "")
	if !errors.Is(err, identity.ErrEmailLinkConfirmationRequired) {
		t.Fatalf("new confirmation: %v", err)
	}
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
	// Enrollment code replay is rejected immediately (F15); advance to the next 30s step.
	if _, _, err := f.svc.VerifyOAuthMFAChallenge(ctx, "app", chal1.ChallengeToken, enrollCode, "198.51.100.2", "TestUA", true); !errors.Is(err, identity.ErrTOTPReplayed) {
		t.Fatalf("enrollment code replay: %v", err)
	}
	f.now = f.now.Add(30 * time.Second)
	enrollCode, _ = totp.GenerateCode(setup.Secret, f.now)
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
