package oauth2

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPKCEStateNonceAndSSRFProtection(t *testing.T) {
	// RFC 7636 Appendix B test vector + random PKCE/state/nonce generation.
	const rfcV, rfcC = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if ComputePKCEChallenge(rfcV) != rfcC || !VerifyPKCE(rfcV, rfcC) || VerifyPKCE("too-short", ComputePKCEChallenge("too-short")) {
		t.Fatal("PKCE RFC vector / short verifier check failed")
	}
	p1, err := GeneratePKCE()
	p2, err2 := GeneratePKCE()
	if err != nil || err2 != nil || p1.Method != PKCEChallengeMethodS256 || len(p1.Verifier) != 43 || p1.Verifier == p2.Verifier || !VerifyPKCE(p1.Verifier, p1.Challenge) || VerifyPKCE(p2.Verifier, p1.Challenge) {
		t.Fatalf("GeneratePKCE mismatch: %+v %v %v", p1, err, err2)
	}
	s1, err := GenerateState()
	n1, err2 := GenerateNonce()
	if err != nil || err2 != nil || len(s1) != 43 || len(n1) != 43 || n1 == s1 {
		t.Fatalf("State/Nonce failed: %v %v", err, err2)
	}

	// Outbound endpoint URL & SSRF checks block loopback by default; browser RedirectURL allows RFC 8252 loopback.
	for _, u := range []string{
		"https://accounts.google.com/o/oauth2/v2/auth", "https://example.com:8443/oauth/token",
	} {
		if err := ValidateEndpointURL(u); err != nil {
			t.Errorf("allowed URL %q rejected: %v", u, err)
		}
	}
	for _, u := range []string{
		"http://127.0.0.1:8080/callback", "http://localhost:3000/callback", "http://[::1]:8080/callback",
		"https://127.0.0.1/token",
	} {
		if err := ValidateEndpointURL(u); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("outbound loopback URL %q should be blocked by default, got: %v", u, err)
		}
		if err := ValidateEndpointURL(u, WithURLAllowLoopback(true)); err != nil {
			t.Errorf("explicit loopback opt-in for %q rejected: %v", u, err)
		}
		if err := ValidateRedirectURL(u); err != nil {
			t.Errorf("RFC 8252 redirect URL %q rejected: %v", u, err)
		}
	}
	for _, u := range []string{
		"", "http://example.com/callback", "ftp://example.com/token", "javascript:alert(1)",
		"https://user:pass@example.com/token", "https://example.com/token#frag", "https://example.com/token with space",
		"https://169.254.169.254/latest/meta-data", "https://10.0.0.1/token", "https://172.16.5.4/token",
		"https://192.168.1.10/token", "https://100.64.0.1/token", "https://0.0.0.0/token",
		"https://[fe80::1]/token", "https://[::ffff:169.254.169.254]/token", "https://[64:ff9b::a9fe:a9fe]/token",
		"https://[64:ff9b:1::a9fe:a9fe]/token", "https://[2002:a9fe:a9fe::1]/token", "https://[2001::1]/token",
		"https://240.0.0.1/token", "http://[::1%25lo0]:8080/callback",
	} {
		if err := ValidateEndpointURL(u); err == nil {
			t.Errorf("disallowed URL %q accepted", u)
		}
	}
	for _, u := range []string{"https://169.254.169.254/tok", "https://[::ffff:169.254.169.254]/tok", "https://[64:ff9b::a9fe:a9fe]/tok", "https://[2002:a9fe:a9fe::1]/tok", "https://240.0.0.1/tok"} {
		if err := ValidateEndpointURL(u, WithURLAllowPrivateIPs(true)); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("always-blocked %s: %v", u, err)
		}
	}
	if err := ValidateEndpointURL("https://10.20.30.40/tok", WithURLAllowPrivateIPs(false)); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("private IP default: %v", err)
	}
	if err := ValidateEndpointURL("https://10.20.30.40/tok", WithURLAllowPrivateIPs(true)); err != nil {
		t.Fatalf("private IP allowed: %v", err)
	}

	// Outbound redirect blocked & >1 MiB response rejected.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "http://127.0.0.1/evil", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("a", maxResponseBytes+16)))
	}))
	defer srv.Close()
	cl := NewClient(WithAllowLoopback(true))
	pRedir, _ := NewProvider(ProviderConfig{ID: "oidc-redir", Kind: PresetOIDC, ClientID: "cid", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/redir", UserInfoURL: srv.URL + "/u"}, WithProviderAllowLoopback(true))
	if _, err := cl.ExchangeCode(context.Background(), pRedir, ExchangeParams{Code: "c", RedirectURI: "http://127.0.0.1:8080/cb"}); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("redirect block: %v", err)
	}
	pBig, _ := NewProvider(ProviderConfig{ID: "oidc-big", Kind: PresetOIDC, ClientID: "cid", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/big", UserInfoURL: srv.URL + "/u"}, WithProviderAllowLoopback(true))
	if _, err := cl.ExchangeCode(context.Background(), pBig, ExchangeParams{Code: "c", RedirectURI: "http://127.0.0.1:8080/cb"}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized response: %v", err)
	}
}

func TestPresetsBuildAuthURLAndValidation(t *testing.T) {
	if len(BuiltinPresets()) != 52 || !IsBuiltinPreset("github") || !IsBuiltinPreset("discord") || IsBuiltinPreset("oidc") || CanonicalOrder("google") >= CanonicalOrder("github") || CanonicalOrder("oidc") != 900 || CanonicalOrder("custom") != 910 || CanonicalOrder("unknown") != 999 {
		t.Fatal("preset metadata mismatch")
	}
	for _, bad := range []ProviderConfig{
		{ID: "microsoft", ClientID: "c", Tenant: "../evil"},
		{ID: "mycorp", ClientID: "c", AuthURL: "https://idp.example.com/auth"},
		{ID: "Bad ID!", ClientID: "c"}, {ID: "github"}, {ID: "x", Kind: "unsupported", ClientID: "c"},
		{ID: "github", ClientID: "c", AuthURL: "http://evil.example.com/auth"},
		{ID: "oidc", ClientID: "c", AuthURL: "https://idp.example.com/a", TokenURL: "https://idp.example.com/t"},
	} {
		if _, err := NewProvider(bad); !errors.Is(err, ErrInvalidProviderConfig) {
			t.Errorf("bad config %+v: %v", bad, err)
		}
	}

	cl := NewClient()
	pkce, _ := GeneratePKCE()
	gh, _ := NewProvider(ProviderConfig{ID: "github", ClientID: "gh_id", ClientSecret: "gh_sec"})
	ghURL, err := cl.BuildAuthURL(gh, AuthURLParams{RedirectURI: "https://app.example.com/cb", State: "state_123", CodeChallenge: pkce.Challenge, ExtraParams: map[string]string{"state": "evil", "prompt": "consent"}})
	if u, _ := url.Parse(ghURL); err != nil || u.Query().Get("state") != "state_123" || u.Query().Get("code_challenge") != pkce.Challenge || u.Query().Get("code_challenge_method") != "S256" || u.Query().Get("prompt") != "consent" {
		t.Fatalf("github auth URL: %s err=%v", ghURL, err)
	}
	ap, _ := NewProvider(ProviderConfig{ID: "apple", ClientID: "com.example.web"})
	apURL, _ := cl.BuildAuthURL(ap, AuthURLParams{RedirectURI: "https://app.example.com/cb", State: "st", Nonce: "nonce_ap"})
	if u, _ := url.Parse(apURL); u.Query().Get("response_mode") != "form_post" || u.Query().Get("nonce") != "nonce_ap" {
		t.Fatalf("apple auth URL: %s", apURL)
	}
	wx, _ := NewProvider(ProviderConfig{ID: "wechat", ClientID: "wx_appid"})
	wxURL, _ := cl.BuildAuthURL(wx, AuthURLParams{RedirectURI: "https://app.example.com/cb", State: "st"})
	if u, _ := url.Parse(wxURL); u.Query().Get("appid") != "wx_appid" || u.Fragment != "wechat_redirect" {
		t.Fatalf("wechat auth URL: %s", wxURL)
	}
	fb, _ := NewProvider(ProviderConfig{ID: "facebook", ClientID: "fb_id"})
	fbURL, _ := cl.BuildAuthURL(fb, AuthURLParams{RedirectURI: "https://app.example.com/cb", State: "st"})
	if u, _ := url.Parse(fbURL); u.Query().Get("scope") != "email,public_profile" {
		t.Fatalf("facebook scopes: %s", u.Query().Get("scope"))
	}
	gh2, _ := NewProvider(ProviderConfig{ID: "github", ClientID: "gh_id_2", ClientSecret: "gh_sec"})
	if gh.RegistrationFingerprint() == gh2.RegistrationFingerprint() {
		t.Fatal("duplicate registration fingerprints")
	}

	pkceOff := false
	cp, err := NewProvider(ProviderConfig{
		ID: "corp_idp", DisplayName: "Corp SSO", Icon: "shield", ClientID: "cid_1",
		AuthURL: "https://10.0.0.50/oauth/authorize", TokenURL: "https://10.0.0.50/oauth/token", UserInfoURL: "https://10.0.0.50/oauth/userinfo",
		Scopes: []string{"openid", " ", "email"}, PKCE: &pkceOff,
	}, WithProviderAllowPrivateIPs(true))
	if err != nil || cp.ID() != "corp_idp" || cp.Kind() != PresetCustom || cp.DisplayName() != "Corp SSO" ||
		cp.Icon() != "shield" || cp.ClientID() != "cid_1" || cp.UsesPKCE() || cp.Issuer() != "https://10.0.0.50" ||
		cp.AuthURL() != "https://10.0.0.50/oauth/authorize" || cp.TokenURL() != "https://10.0.0.50/oauth/token" ||
		cp.UserInfoURL() != "https://10.0.0.50/oauth/userinfo" || cp.JWKSURL() != "" || len(cp.Scopes()) != 2 {
		t.Fatalf("custom provider: %+v err=%v", cp, err)
	}
}

func TestHTTPExchangeFetchAllProvidersAppleRS256AndErrorPaths(t *testing.T) {
	ctx := context.Background()
	pkce, _ := GeneratePKCE()
	applePriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	signJWT := func(hdr, claims map[string]any) string {
		hb, _ := json.Marshal(hdr)
		cb, _ := json.Marshal(claims)
		in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		d := sha256.Sum256([]byte(in))
		sig, err := rsa.SignPKCS1v15(rand.Reader, applePriv, crypto.SHA256, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return in + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	validAppleJWT := signJWT(
		map[string]any{"alg": "RS256", "kid": "apple-key-1"},
		map[string]any{"iss": "https://appleid.apple.com", "aud": "com.example.web", "exp": now.Add(5 * time.Minute).Unix(), "sub": "apple_sub_001", "nonce": "nonce_xyz", "email": "Alice@iCloud.com", "email_verified": "true"},
	)
	jwksBytes, _ := json.Marshal(map[string]any{"keys": []map[string]any{{"kty": "RSA", "kid": "apple-key-1", "use": "sig", "alg": "RS256", "e": "AQAB", "n": base64.RawURLEncoding.EncodeToString(applePriv.PublicKey.N.Bytes())}}})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oidc/token":
			_ = r.ParseForm()
			if !VerifyPKCE(r.FormValue("code_verifier"), pkce.Challenge) {
				http.Error(w, `{"error":"invalid_grant"}`, 400)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"oidc_tok","token_type":"Bearer","expires_in":3600}`))
		case "/oidc/userinfo":
			if r.Header.Get("Authorization") != "Bearer oidc_tok" {
				http.Error(w, "unauth", 401)
				return
			}
			_, _ = w.Write([]byte(`{"sub":"oidc_42","name":"OIDC User","email":"OIDC@Example.COM","email_verified":true,"picture":"https://cdn.example.com/a.png","department":"eng"}`))
		case "/github/token":
			w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
			_, _ = w.Write([]byte("access_token=gh_tok&token_type=bearer&scope=read:user,user:email"))
		case "/github/user":
			_, _ = w.Write([]byte(`{"id":9001,"login":"octocat","name":"Octo Cat","email":"public-unverified@github.com","avatar_url":"https://avatars.example/1"}`))
		case "/github/emails":
			_, _ = w.Write([]byte(`[{"email":"secondary@github.com","primary":false,"verified":true},{"email":"primary@github.com","primary":true,"verified":true}]`))
		case "/gh/user":
			_, _ = w.Write([]byte(`{"id":77,"login":"devuser"}`))
		case "/gh/emails":
			_, _ = w.Write([]byte(`[{"email":"unverified@example.com","primary":true,"verified":false},{"email":"backup@example.com","primary":false,"verified":true}]`))
		case "/google/token":
			_, _ = w.Write([]byte(`{"access_token":"gg_tok"}`))
		case "/google/userinfo":
			_, _ = w.Write([]byte(`{"sub":"gg_202","name":"G User","email":"guser@gmail.com","email_verified":true,"picture":"https://lh3.example/p"}`))
		case "/facebook/token":
			_, _ = w.Write([]byte(`{"access_token":"fb_tok"}`))
		case "/facebook/me":
			_, _ = w.Write([]byte(`{"id":"fb_303","name":"FB User","email":"fb@meta.com","picture":{"data":{"url":"https://fb.example/pic.jpg"}}}`))
		case "/microsoft/token":
			_, _ = w.Write([]byte(`{"access_token":"ms_tok"}`))
		case "/microsoft/me":
			_, _ = w.Write([]byte(`{"id":"ms_404","displayName":"MS User","userPrincipalName":"ms@outlook.com"}`))
		case "/wechat/token":
			if r.URL.Query().Get("appid") != "wx_id" || r.URL.Query().Get("code") != "code_wx" {
				http.Error(w, "bad", 400)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"wx_tok","openid":"wx_open_505","unionid":"wx_union_505"}`))
		case "/wechat/userinfo":
			_, _ = w.Write([]byte(`{"openid":"wx_open_505","unionid":"wx_union_505","nickname":"微信用户","headimgurl":"https://wx.example/h.png"}`))
		case "/qq/token":
			_, _ = w.Write([]byte(`access_token=qq_tok&expires_in=7776000`))
		case "/qq/me":
			_, _ = w.Write([]byte(`callback( {"client_id":"qq_id","openid":"qq_open_606"} );`))
		case "/qq/userinfo":
			_, _ = w.Write([]byte(`{"nickname":"QQ用户","figureurl_qq_2":"https://q.qlogo.cn/a.png"}`))
		case "/apple/token":
			_, _ = w.Write([]byte(`{"id_token":"` + validAppleJWT + `"}`))
		case "/apple/keys":
			_, _ = w.Write(jwksBytes)
		case "/bad/token":
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		case "/bad/userinfo-nosub":
			_, _ = w.Write([]byte(`{"email":"nosub@example.com"}`))
		case "/bad/userinfo-502":
			http.Error(w, "upstream", http.StatusBadGateway)
		case "/wx/token-err":
			_, _ = w.Write([]byte(`{"errcode":40029,"errmsg":"invalid code"}`))
		case "/wx/userinfo-err":
			_, _ = w.Write([]byte(`{"errcode":40003,"errmsg":"invalid openid"}`))
		case "/qq/token-err":
			_, _ = w.Write([]byte(`{"error":10001,"error_description":"bad code"}`))
		case "/qq/me-bad":
			_, _ = w.Write([]byte(`callback( {} );`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cl := NewClient(WithNow(func() time.Time { return now }), WithTimeout(5*time.Second), WithAllowPrivateIPs(false), WithAllowLoopback(true), WithHTTPClient(NewSafeHTTPClient(5*time.Second, false, WithURLAllowLoopback(true))))
	redir := "http://127.0.0.1:8080/callback"

	// 1. OIDC PKCE + mismatch rejection.
	oidcProv, _ := NewProvider(ProviderConfig{ID: "okta-corp", Kind: PresetOIDC, ClientID: "okta_cid", ClientSecret: "okta_sec", Issuer: "https://corp.okta.example", AuthURL: srv.URL + "/oidc/auth", TokenURL: srv.URL + "/oidc/token", UserInfoURL: srv.URL + "/oidc/userinfo"}, WithProviderAllowLoopback(true))
	if prof, _, err := cl.ExchangeAndFetchUserInfo(ctx, oidcProv, ExchangeParams{Code: "c", RedirectURI: redir, CodeVerifier: pkce.Verifier}, FetchProfileOptions{}); err != nil || prof.Issuer != "https://corp.okta.example" || prof.Subject != "oidc_42" || prof.Email != "oidc@example.com" || !prof.EmailVerified || prof.RawClaims["department"] != "eng" {
		t.Fatalf("OIDC: %+v err=%v", prof, err)
	}
	if _, _, err := cl.ExchangeAndFetchUserInfo(ctx, oidcProv, ExchangeParams{Code: "c", RedirectURI: redir, CodeVerifier: "wrong-verifier-00000000000000000000000000000000"}, FetchProfileOptions{}); !errors.Is(err, ErrTokenExchangeFailed) {
		t.Fatalf("PKCE mismatch: %v", err)
	}

	// 2. GitHub, Google, Facebook, Microsoft, WeChat, QQ.
	for _, tc := range []struct {
		cfg                        ProviderConfig
		code, sub, name, mail, pic string
	}{
		{ProviderConfig{ID: "github", ClientID: "gh_id", ClientSecret: "gh_sec", AuthURL: srv.URL + "/github/auth", TokenURL: srv.URL + "/github/token", UserInfoURL: srv.URL + "/github/user", GitHubEmailsURL: srv.URL + "/github/emails"}, "c", "9001", "Octo Cat", "primary@github.com", "https://avatars.example/1"},
		{ProviderConfig{ID: "google", ClientID: "gg", AuthURL: srv.URL + "/g", TokenURL: srv.URL + "/google/token", UserInfoURL: srv.URL + "/google/userinfo"}, "c", "gg_202", "G User", "guser@gmail.com", "https://lh3.example/p"},
		{ProviderConfig{ID: "facebook", ClientID: "fb", AuthURL: srv.URL + "/f", TokenURL: srv.URL + "/facebook/token", UserInfoURL: srv.URL + "/facebook/me"}, "c", "fb_303", "FB User", "fb@meta.com", "https://fb.example/pic.jpg"},
		{ProviderConfig{ID: "microsoft", ClientID: "ms", Tenant: "contoso.onmicrosoft.com", AuthURL: srv.URL + "/m", TokenURL: srv.URL + "/microsoft/token", UserInfoURL: srv.URL + "/microsoft/me"}, "c", "ms_404", "MS User", "ms@outlook.com", ""},
		{ProviderConfig{ID: "wechat", ClientID: "wx_id", ClientSecret: "wx_sec", AuthURL: srv.URL + "/w", TokenURL: srv.URL + "/wechat/token", UserInfoURL: srv.URL + "/wechat/userinfo"}, "code_wx", "wx_union_505", "微信用户", "", "https://wx.example/h.png"},
		{ProviderConfig{ID: "qq", ClientID: "qq_id", ClientSecret: "qq_sec", AuthURL: srv.URL + "/q", TokenURL: srv.URL + "/qq/token", UserInfoURL: srv.URL + "/qq/userinfo", QQOpenIDURL: srv.URL + "/qq/me"}, "c", "qq_open_606", "QQ用户", "", "https://q.qlogo.cn/a.png"},
	} {
		p, err := NewProvider(tc.cfg, WithProviderAllowLoopback(true))
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := cl.ExchangeAndFetchUserInfo(ctx, p, ExchangeParams{Code: tc.code, RedirectURI: redir}, FetchProfileOptions{})
		if err != nil || got.Subject != tc.sub || got.DisplayName != tc.name || got.Email != tc.mail || got.AvatarURL != tc.pic {
			t.Fatalf("%s: got %+v err=%v", tc.cfg.ID, got, err)
		}
	}

	// 3. Apple form_post + RS256 verification + negative JWT checks.
	cb, err := ParseAppleFormPost(url.Values{"code": {"apple_code_1"}, "state": {"st"}, "user": {`{"name":{"firstName":"Alice","lastName":"Apple"},"email":"alice@icloud.com"}`}})
	if err != nil || cb.Code != "apple_code_1" || cb.UserJSON == "" {
		t.Fatalf("ParseAppleFormPost: %+v err=%v", cb, err)
	}
	if _, err := ParseAppleFormPost(url.Values{"error": {"user_cancelled_authorize"}}); err == nil {
		t.Fatal("expected Apple error callback failure")
	}
	if _, err := ParseAppleFormPost(url.Values{"state": {"s"}}); err == nil {
		t.Fatal("expected missing code/id_token failure")
	}
	appleProv, _ := NewProvider(ProviderConfig{ID: "apple", ClientID: "com.example.web", ClientSecret: "sec", AuthURL: srv.URL + "/apple/auth", TokenURL: srv.URL + "/apple/token", JWKSURL: srv.URL + "/apple/keys"}, WithProviderAllowLoopback(true))
	if ap, _, err := cl.ExchangeAndFetchUserInfo(ctx, appleProv, ExchangeParams{Code: cb.Code, RedirectURI: redir}, FetchProfileOptions{Nonce: "nonce_xyz", AppleUserJSON: cb.UserJSON}); err != nil || ap.Subject != "apple_sub_001" || ap.Email != "alice@icloud.com" || !ap.EmailVerified || ap.DisplayName != "Alice Apple" {
		t.Fatalf("Apple exchange: %+v err=%v", ap, err)
	}
	algNone := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"apple-key-1"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://appleid.apple.com","aud":"com.example.web","exp":9999999999,"sub":"evil"}`)) + "."
	for name, tc := range map[string]struct {
		tok   string
		nonce string
	}{
		"wrong_nonce":      {validAppleJWT, "wrong"},
		"expired":          {signJWT(map[string]any{"alg": "RS256", "kid": "apple-key-1"}, map[string]any{"iss": "https://appleid.apple.com", "aud": "com.example.web", "exp": now.Add(-time.Second).Unix(), "sub": "a"}), ""},
		"wrong_aud":        {signJWT(map[string]any{"alg": "RS256", "kid": "apple-key-1"}, map[string]any{"iss": "https://appleid.apple.com", "aud": "com.other", "exp": now.Add(time.Minute).Unix(), "sub": "a"}), ""},
		"alg_none":         {algNone, ""},
		"tampered":         {validAppleJWT[:len(validAppleJWT)-2] + "AA", ""},
		"future_nbf":       {signJWT(map[string]any{"alg": "RS256", "kid": "apple-key-1"}, map[string]any{"iss": "https://appleid.apple.com", "aud": []string{"com.other", "com.example.web"}, "nbf": now.Add(5 * time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix(), "sub": "a"}), ""},
		"unknown_kid":      {signJWT(map[string]any{"alg": "RS256", "kid": "unknown"}, map[string]any{"iss": "https://appleid.apple.com", "aud": "com.example.web", "exp": now.Add(time.Minute).Unix(), "sub": "a"}), ""},
		"multi_aud_no_azp": {signJWT(map[string]any{"alg": "RS256", "kid": "apple-key-1"}, map[string]any{"iss": "https://appleid.apple.com", "aud": []string{"com.other", "com.example.web"}, "exp": now.Add(time.Minute).Unix(), "sub": "a"}), ""},
		"wrong_azp":        {signJWT(map[string]any{"alg": "RS256", "kid": "apple-key-1"}, map[string]any{"iss": "https://appleid.apple.com", "aud": "com.example.web", "azp": "com.other", "exp": now.Add(time.Minute).Unix(), "sub": "a"}), ""},
		"crit_header":      {signJWT(map[string]any{"alg": "RS256", "kid": "apple-key-1", "crit": []string{"exp"}}, map[string]any{"iss": "https://appleid.apple.com", "aud": "com.example.web", "exp": now.Add(time.Minute).Unix(), "sub": "a"}), ""},
		"typ_at_jwt":       {signJWT(map[string]any{"alg": "RS256", "kid": "apple-key-1", "typ": "at+jwt"}, map[string]any{"iss": "https://appleid.apple.com", "aud": "com.example.web", "exp": now.Add(time.Minute).Unix(), "sub": "a"}), ""},
	} {
		if _, err := cl.FetchUserInfo(ctx, appleProv, TokenResponse{IDToken: tc.tok}, FetchProfileOptions{Nonce: tc.nonce}); !errors.Is(err, ErrInvalidIDToken) {
			t.Errorf("Apple %s: got %v want ErrInvalidIDToken", name, err)
		}
	}
	arrJWT := signJWT(map[string]any{"alg": "RS256", "kid": "apple-key-1"}, map[string]any{"iss": "https://appleid.apple.com", "aud": []string{"com.other", "com.example.web"}, "azp": "com.example.web", "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix(), "sub": "apple_sub_arr", "email": "arr@icloud.com", "email_verified": true})
	if ap, err := cl.FetchUserInfo(ctx, appleProv, TokenResponse{IDToken: arrJWT}, FetchProfileOptions{}); err != nil || ap.Subject != "apple_sub_arr" || !ap.EmailVerified {
		t.Fatalf("Apple array aud: %+v err=%v", ap, err)
	}

	// 4. Edge cases & upstream error paths.
	if _, err := RandomToken(0); err == nil {
		t.Fatal("RandomToken(0)")
	}
	if _, err := ParseAppleUserJSON("{invalid"); err == nil {
		t.Fatal("invalid Apple user JSON")
	}
	if u, err := ParseAppleUserJSON(""); err != nil || u.DisplayName() != "" {
		t.Fatalf("empty Apple user JSON: %+v %v", u, err)
	}
	if _, err := cl.BuildAuthURL(nil, AuthURLParams{State: "s", RedirectURI: redir}); !errors.Is(err, ErrInvalidProviderConfig) {
		t.Fatalf("nil provider auth URL: %v", err)
	}
	if _, err := cl.BuildAuthURL(oidcProv, AuthURLParams{State: "", RedirectURI: redir}); err == nil {
		t.Fatal("empty state")
	}
	if _, err := cl.BuildAuthURL(oidcProv, AuthURLParams{State: "s", RedirectURI: "http://evil.example.com/cb"}); err == nil {
		t.Fatal("non-HTTPS redirect")
	}
	if _, err := cl.ExchangeCode(ctx, nil, ExchangeParams{Code: "c", RedirectURI: redir}); !errors.Is(err, ErrInvalidProviderConfig) {
		t.Fatalf("nil provider exchange: %v", err)
	}
	if _, err := cl.ExchangeCode(ctx, oidcProv, ExchangeParams{RedirectURI: redir}); !errors.Is(err, ErrTokenExchangeFailed) {
		t.Fatalf("empty code: %v", err)
	}

	badStd, _ := NewProvider(ProviderConfig{ID: "oidc-bad", Kind: PresetOIDC, ClientID: "c", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/bad/token", UserInfoURL: srv.URL + "/bad/userinfo-nosub"}, WithProviderAllowLoopback(true))
	if _, err := cl.ExchangeCode(ctx, badStd, ExchangeParams{Code: "c", RedirectURI: redir}); !errors.Is(err, ErrTokenExchangeFailed) {
		t.Fatalf("bad token: %v", err)
	}
	if _, err := cl.FetchUserInfo(ctx, badStd, TokenResponse{AccessToken: "t"}, FetchProfileOptions{}); !errors.Is(err, ErrUserInfoFailed) {
		t.Fatalf("missing sub: %v", err)
	}
	if _, err := cl.FetchUserInfo(ctx, badStd, TokenResponse{}, FetchProfileOptions{}); !errors.Is(err, ErrUserInfoFailed) {
		t.Fatalf("missing access_token: %v", err)
	}
	bad502, _ := NewProvider(ProviderConfig{ID: "oidc-502", Kind: PresetOIDC, ClientID: "c", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/bad/token", UserInfoURL: srv.URL + "/bad/userinfo-502"}, WithProviderAllowLoopback(true))
	if _, err := cl.FetchUserInfo(ctx, bad502, TokenResponse{AccessToken: "t"}, FetchProfileOptions{}); !errors.Is(err, ErrUserInfoFailed) {
		t.Fatalf("502 userinfo: %v", err)
	}
	ghFB, _ := NewProvider(ProviderConfig{ID: "github", ClientID: "c", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/t", UserInfoURL: srv.URL + "/gh/user", GitHubEmailsURL: srv.URL + "/gh/emails"}, WithProviderAllowLoopback(true))
	if gp, err := cl.FetchUserInfo(ctx, ghFB, TokenResponse{AccessToken: "t"}, FetchProfileOptions{}); err != nil || gp.Email != "backup@example.com" || !gp.EmailVerified || gp.DisplayName != "devuser" {
		t.Fatalf("GitHub secondary email fallback: %+v err=%v", gp, err)
	}
	wxBad, _ := NewProvider(ProviderConfig{ID: "wechat", ClientID: "wx", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/wx/token-err", UserInfoURL: srv.URL + "/wx/userinfo-err"}, WithProviderAllowLoopback(true))
	if _, err := cl.ExchangeCode(ctx, wxBad, ExchangeParams{Code: "c"}); !errors.Is(err, ErrTokenExchangeFailed) {
		t.Fatalf("wx token err: %v", err)
	}
	if _, err := cl.FetchUserInfo(ctx, wxBad, TokenResponse{AccessToken: "t", OpenID: "o"}, FetchProfileOptions{}); !errors.Is(err, ErrUserInfoFailed) {
		t.Fatalf("wx userinfo err: %v", err)
	}
	if _, err := cl.FetchUserInfo(ctx, wxBad, TokenResponse{AccessToken: "t"}, FetchProfileOptions{}); !errors.Is(err, ErrUserInfoFailed) {
		t.Fatalf("wx missing openid: %v", err)
	}
	qqBad, _ := NewProvider(ProviderConfig{ID: "qq", ClientID: "qq", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/qq/token-err", UserInfoURL: srv.URL + "/qq/u", QQOpenIDURL: srv.URL + "/qq/me-bad"}, WithProviderAllowLoopback(true))
	if _, err := cl.ExchangeCode(ctx, qqBad, ExchangeParams{Code: "c", RedirectURI: redir}); !errors.Is(err, ErrTokenExchangeFailed) {
		t.Fatalf("qq token err: %v", err)
	}
	if _, err := cl.FetchUserInfo(ctx, qqBad, TokenResponse{AccessToken: "t"}, FetchProfileOptions{}); !errors.Is(err, ErrUserInfoFailed) {
		t.Fatalf("qq missing openid: %v", err)
	}
}
