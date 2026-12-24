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
	"sync/atomic"
	"testing"
	"time"
)

func TestPhase3OAuth2ProtocolFixesAndCaching(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }

	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signRS := func(k *rsa.PrivateKey, kid, iss, aud, sub string) string {
		hb, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"})
		cb, _ := json.Marshal(map[string]any{"iss": iss, "aud": aud, "sub": sub, "exp": now.Add(time.Hour).Unix()})
		in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		d := sha256.Sum256([]byte(in))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
		return in + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	jwkFor := func(k *rsa.PrivateKey, kid string) map[string]any {
		return map[string]any{
			"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "e": "AQAB",
			"n": base64.RawURLEncoding.EncodeToString(k.PublicKey.N.Bytes()),
		}
	}

	var jwksHits, discHits atomic.Int32
	var activeKey atomic.Int32
	activeKey.Store(1)
	var srvURL string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			discHits.Add(1)
			w.Header().Set("Cache-Control", "max-age=300")
			_ = json.NewEncoder(w).Encode(OIDCDiscovery{
				Issuer:                srvURL,
				AuthorizationEndpoint: srvURL + "/auth",
				TokenEndpoint:         srvURL + "/token",
				UserInfoEndpoint:      srvURL + "/userinfo",
				JWKSURI:               srvURL + "/jwks",
			})
		case "/jwks":
			jwksHits.Add(1)
			w.Header().Set("Cache-Control", "max-age=600")
			keys := []map[string]any{jwkFor(key1, "k1")}
			if activeKey.Load() == 2 {
				keys = append(keys, jwkFor(key2, "k2"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
		case "/naver/token":
			_, _ = w.Write([]byte(`{"access_token":"nv_tok","expires_in":"3600"}`))
		case "/qq/token":
			_, _ = w.Write([]byte(`{"access_token":"qq_tok","expires_in":"7200"}`))
		case "/qq/me":
			_, _ = w.Write([]byte(`callback( {"openid":"qq_u1"} );`))
		case "/qq/err-userinfo":
			_, _ = w.Write([]byte(`{"ret":-1,"msg":"bad token"}`))
		case "/vk/err-userinfo":
			_, _ = w.Write([]byte(`{"error":{"error_code":5,"error_msg":"invalid token"}}`))
		case "/google/userinfo":
			_, _ = w.Write([]byte(`{"sub":"g1","given_name":"Ada","family_name":"Lovelace","email":"ada@example.test","email_verified":true}`))
		case "/badgr/userinfo":
			_, _ = w.Write([]byte(`{"result":[{"entityId":"b1","firstName":"B","lastName":"U","emails":[{"email":"unver@badgr.test","primary":true,"verified":false},{"email":"ver@badgr.test","primary":false,"verified":true}]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	cl := NewClient(WithNow(clock), WithAllowLoopback(true))

	// 1. OIDC Discovery caches within TTL and enforces exact issuer equality (trailing slash rejected).
	if _, err := cl.DiscoverOIDC(ctx, srvURL); err != nil {
		t.Fatalf("DiscoverOIDC #1: %v", err)
	}
	if _, err := cl.DiscoverOIDC(ctx, srvURL); err != nil {
		t.Fatalf("DiscoverOIDC #2: %v", err)
	}
	if discHits.Load() != 1 {
		t.Fatalf("expected 1 discovery fetch (cached), got %d", discHits.Load())
	}
	if _, err := cl.DiscoverOIDC(ctx, srvURL+"/"); !errors.Is(err, ErrInvalidProviderConfig) {
		t.Fatalf("expected trailing-slash issuer mismatch error, got %v", err)
	}

	// 2. JWKS caches within TTL and respects unknown-kid refresh cooldown (10s).
	tok1 := signRS(key1, "k1", srvURL, "cid", "sub1")
	tok2 := signRS(key2, "k2", srvURL, "cid", "sub2")
	if _, err := cl.VerifyIDToken(ctx, srvURL+"/jwks", srvURL, "cid", "", tok1); err != nil {
		t.Fatalf("VerifyIDToken k1 #1: %v", err)
	}
	if _, err := cl.VerifyIDToken(ctx, srvURL+"/jwks", srvURL, "cid", "", tok1); err != nil {
		t.Fatalf("VerifyIDToken k1 #2: %v", err)
	}
	if jwksHits.Load() != 1 {
		t.Fatalf("expected 1 jwks fetch, got %d", jwksHits.Load())
	}
	activeKey.Store(2)
	// Within 10s cooldown: unknown kid must NOT trigger refresh.
	if _, err := cl.VerifyIDToken(ctx, srvURL+"/jwks", srvURL, "cid", "", tok2); !errors.Is(err, ErrInvalidIDToken) {
		t.Fatalf("expected ErrInvalidIDToken during cooldown, got %v", err)
	}
	if jwksHits.Load() != 1 {
		t.Fatalf("jwks refreshed inside cooldown: hits=%d", jwksHits.Load())
	}
	// Past 10s cooldown: unknown kid refreshes JWKS and succeeds.
	now = now.Add(15 * time.Second)
	if prof, err := cl.VerifyIDToken(ctx, srvURL+"/jwks", srvURL, "cid", "", tok2); err != nil || prof.Subject != "sub2" {
		t.Fatalf("VerifyIDToken k2 after cooldown: %+v err=%v", prof, err)
	}
	if jwksHits.Load() != 2 {
		t.Fatalf("expected 2 jwks fetches after rotation, got %d", jwksHits.Load())
	}

	// 3. String expires_in parsed via flexInt64 (Naver & QQ).
	redir := "http://127.0.0.1:8080/cb"
	naver, _ := NewProvider(ProviderConfig{ID: "naver", Kind: PresetNaver, ClientID: "c", ClientSecret: "s", AuthURL: srvURL + "/a", TokenURL: srvURL + "/naver/token", UserInfoURL: srvURL + "/google/userinfo"}, WithProviderAllowLoopback(true))
	if tok, err := cl.ExchangeCode(ctx, naver, ExchangeParams{Code: "c", RedirectURI: redir}); err != nil || tok.ExpiresIn != 3600 {
		t.Fatalf("naver string expires_in: %+v err=%v", tok, err)
	}
	qq, _ := NewProvider(ProviderConfig{ID: "qq", Kind: PresetQQ, ClientID: "c", ClientSecret: "s", AuthURL: srvURL + "/a", TokenURL: srvURL + "/qq/token", UserInfoURL: srvURL + "/qq/err-userinfo", QQOpenIDURL: srvURL + "/qq/me"}, WithProviderAllowLoopback(true))
	qqTok, err := cl.ExchangeCode(ctx, qq, ExchangeParams{Code: "c", RedirectURI: redir})
	if err != nil || qqTok.ExpiresIn != 7200 {
		t.Fatalf("qq string expires_in: %+v err=%v", qqTok, err)
	}

	// 4. QQ ret != 0 and VK raw["error"] fail cleanly.
	if _, err := cl.FetchUserInfo(ctx, qq, qqTok, FetchProfileOptions{}); !errors.Is(err, ErrUserInfoFailed) {
		t.Fatalf("qq ret!=0 expected ErrUserInfoFailed, got %v", err)
	}
	vk, _ := NewProvider(ProviderConfig{ID: "vk", Kind: PresetVK, ClientID: "c", ClientSecret: "s", AuthURL: srvURL + "/a", TokenURL: srvURL + "/naver/token", UserInfoURL: srvURL + "/vk/err-userinfo"}, WithProviderAllowLoopback(true))
	if _, err := cl.FetchUserInfo(ctx, vk, TokenResponse{AccessToken: "t"}, FetchProfileOptions{}); !errors.Is(err, ErrUserInfoFailed) {
		t.Fatalf("vk API error expected ErrUserInfoFailed, got %v", err)
	}

	// 5. Google given_name + family_name join fix & Badgr verified email preference.
	goog, _ := NewProvider(ProviderConfig{ID: "google", Kind: PresetGoogle, ClientID: "c", ClientSecret: "s", AuthURL: srvURL + "/a", TokenURL: srvURL + "/naver/token", UserInfoURL: srvURL + "/google/userinfo"}, WithProviderAllowLoopback(true))
	if prof, err := cl.FetchUserInfo(ctx, goog, TokenResponse{AccessToken: "t"}, FetchProfileOptions{}); err != nil || prof.DisplayName != "Ada Lovelace" {
		t.Fatalf("google joinName: %+v err=%v", prof, err)
	}
	badgr, _ := NewProvider(ProviderConfig{ID: "badgr", Kind: PresetBadgr, ClientID: "c", ClientSecret: "s", AuthURL: srvURL + "/a", TokenURL: srvURL + "/naver/token", UserInfoURL: srvURL + "/badgr/userinfo"}, WithProviderAllowLoopback(true))
	if prof, err := cl.FetchUserInfo(ctx, badgr, TokenResponse{AccessToken: "t"}, FetchProfileOptions{}); err != nil || prof.Email != "ver@badgr.test" || !prof.EmailVerified {
		t.Fatalf("badgr verified email preference: %+v err=%v", prof, err)
	}

	// 6. PKCE fail-fast when CodeChallenge is omitted + reservedAuthParams protection.
	if _, err := cl.BuildAuthURL(goog, AuthURLParams{RedirectURI: redir, State: "st"}); !errors.Is(err, ErrInvalidProviderConfig) {
		t.Fatalf("expected fail-fast for PKCE missing challenge, got %v", err)
	}
	authURL, err := cl.BuildAuthURL(goog, AuthURLParams{
		RedirectURI: redir, State: "st", CodeChallenge: "challenge123",
		ExtraParams: map[string]string{
			"scope": "evil", "response_mode": "fragment", "grant_type": "password", "client_secret": "leak", "prompt": "select_account",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	if u.Query().Get("scope") == "evil" || u.Query().Get("response_mode") != "" || u.Query().Get("grant_type") != "" || u.Query().Get("client_secret") != "" || u.Query().Get("prompt") != "select_account" {
		t.Fatalf("reservedAuthParams leak: %s", authURL)
	}

	// 7. Pluggable Driver SPI via WithDriver.
	customCl := NewClient(WithDriver("custom", stubDriver{}))
	cust, _ := NewProvider(ProviderConfig{ID: "mycorp", Kind: PresetCustom, ClientID: "c", AuthURL: "https://idp.example.com/a", TokenURL: "https://idp.example.com/t", UserInfoURL: "https://idp.example.com/u"})
	if prof, err := customCl.FetchUserInfo(ctx, cust, TokenResponse{AccessToken: "t"}, FetchProfileOptions{}); err != nil || prof.Subject != "stub_sub" {
		t.Fatalf("WithDriver failed: %+v err=%v", prof, err)
	}
}

type stubDriver struct{}

func (stubDriver) BuildAuthURL(_ *Client, p *Provider, params AuthURLParams) (string, error) {
	return buildStandardAuthURL(p, params, nil)
}
func (stubDriver) ExchangeCode(_ *Client, _ context.Context, _ *Provider, _ ExchangeParams) (TokenResponse, error) {
	return TokenResponse{AccessToken: "stub_tok"}, nil
}
func (stubDriver) FetchProfile(_ *Client, _ context.Context, p *Provider, _ TokenResponse, _ FetchProfileOptions) (ExternalProfile, error) {
	return ExternalProfile{Issuer: p.Issuer(), Subject: "stub_sub", DisplayName: "Stub"}, nil
}
