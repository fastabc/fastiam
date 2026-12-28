package oauth2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastkit/jsonx"
	"github.com/fastabc/fastkit/netx/ssrf"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func assertNoSecretLeak(t *testing.T, label string, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected error, got nil", label)
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Error("oauth failed", "err", err)
	combined := err.Error() + "\n" + fmt.Sprintf("%v", err) + "\n" + logBuf.String()
	for _, secret := range secrets {
		if strings.Contains(combined, secret) {
			t.Fatalf("%s leaked synthetic secret %q in error/log: %s", label, secret, combined)
		}
	}
}

func TestOAuthErrorSanitizationAndSentinelPreservation(t *testing.T) {
	const (
		synthSecret = "SYNTH_CLIENT_SECRET_999"
		synthCode   = "SYNTH_AUTH_CODE_888"
		synthToken  = "SYNTH_ACCESS_TOKEN_777"
		synthBody   = "SYNTH_PROVIDER_REFLECT_666"
	)
	secrets := []string{synthSecret, synthCode, synthToken, synthBody}
	ctx := context.Background()
	redir := "https://app.example.test/oauth/callback"

	t.Run("TransportErrorSanitizedOnGETCredentials", func(t *testing.T) {
		errDial := errors.New("synthetic dial failure")
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("%w: target=%s", errDial, r.URL.String())
		})
		cl := NewClient(WithHTTPClient(&http.Client{Transport: rt}))

		wx, err := NewProvider(ProviderConfig{
			ID:           "wechat",
			ClientID:     "wx_app",
			ClientSecret: synthSecret,
			AuthURL:      "https://open.weixin.qq.com/connect/qrconnect",
			TokenURL:     "https://api.weixin.qq.com/sns/oauth2/access_token",
			UserInfoURL:  "https://api.weixin.qq.com/sns/userinfo",
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = cl.ExchangeCode(ctx, wx, ExchangeParams{Code: synthCode})
		assertNoSecretLeak(t, "wechat token transport", err, secrets...)
		if !errors.Is(err, ErrTokenExchangeFailed) || !errors.Is(err, errDial) {
			t.Fatalf("wechat token sentinels lost: %v", err)
		}
		var urlErr *url.Error
		if !errors.As(err, &urlErr) {
			t.Fatalf("expected *url.Error reachable via errors.As: %v", err)
		}

		_, err = cl.FetchUserInfo(ctx, wx, TokenResponse{AccessToken: synthToken, OpenID: "wx_open"}, FetchProfileOptions{})
		assertNoSecretLeak(t, "wechat userinfo transport", err, secrets...)
		if !errors.Is(err, ErrUserInfoFailed) || !errors.Is(err, errDial) {
			t.Fatalf("wechat userinfo sentinels lost: %v", err)
		}

		qq, err := NewProvider(ProviderConfig{
			ID:           "qq",
			ClientID:     "qq_app",
			ClientSecret: synthSecret,
			AuthURL:      "https://graph.qq.com/oauth2.0/authorize",
			TokenURL:     "https://graph.qq.com/oauth2.0/token",
			UserInfoURL:  "https://graph.qq.com/user/get_user_info",
			QQOpenIDURL:  "https://graph.qq.com/oauth2.0/me",
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = cl.ExchangeCode(ctx, qq, ExchangeParams{Code: synthCode, RedirectURI: redir})
		assertNoSecretLeak(t, "qq token transport", err, secrets...)
		if !errors.Is(err, ErrTokenExchangeFailed) || !errors.Is(err, errDial) {
			t.Fatalf("qq token sentinels lost: %v", err)
		}

		_, err = cl.FetchUserInfo(ctx, qq, TokenResponse{AccessToken: synthToken}, FetchProfileOptions{})
		assertNoSecretLeak(t, "qq openid transport", err, secrets...)
		if !errors.Is(err, ErrUserInfoFailed) || !errors.Is(err, errDial) {
			t.Fatalf("qq openid sentinels lost: %v", err)
		}

		// QQ userinfo stage fails after openid succeeds.
		rtQQUser := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "/me") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"openid":"qq_open_1"}`)),
					Header:     make(http.Header),
				}, nil
			}
			return nil, fmt.Errorf("%w: target=%s", errDial, r.URL.String())
		})
		clQQUser := NewClient(WithHTTPClient(&http.Client{Transport: rtQQUser}))
		_, err = clQQUser.FetchUserInfo(ctx, qq, TokenResponse{AccessToken: synthToken}, FetchProfileOptions{})
		assertNoSecretLeak(t, "qq userinfo transport", err, secrets...)
		if !errors.Is(err, ErrUserInfoFailed) || !errors.Is(err, errDial) {
			t.Fatalf("qq userinfo sentinels lost: %v", err)
		}
	})

	t.Run("RedirectBlockedSanitized", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example.test/steal?leak="+synthBody, http.StatusFound)
		}))
		defer srv.Close()

		cl := NewClient(WithAllowLoopback(true))
		wx, err := NewProvider(ProviderConfig{
			ID:           "wechat",
			ClientID:     "wx_app",
			ClientSecret: synthSecret,
			AuthURL:      srv.URL + "/auth",
			TokenURL:     srv.URL + "/token",
			UserInfoURL:  srv.URL + "/userinfo",
		}, WithProviderAllowLoopback(true))
		if err != nil {
			t.Fatal(err)
		}
		_, err = cl.ExchangeCode(ctx, wx, ExchangeParams{Code: synthCode})
		assertNoSecretLeak(t, "wechat redirect", err, secrets...)
		if !errors.Is(err, ErrTokenExchangeFailed) || !errors.Is(err, ErrRedirectBlocked) || !errors.Is(err, ssrf.ErrRedirectBlocked) {
			t.Fatalf("redirect sentinels lost: %v", err)
		}
		if !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("expected redirect summary in error: %v", err)
		}
	})

	t.Run("SSRFBlockedSanitized", func(t *testing.T) {
		err := ValidateEndpointURL("https://169.254.169.254/token?secret=" + synthSecret)
		assertNoSecretLeak(t, "ssrf validate url", err, secrets...)
		if !errors.Is(err, ErrSSRFBlocked) || !errors.Is(err, ssrf.ErrBlockedDestination) {
			t.Fatalf("ssrf sentinels lost: %v", err)
		}

		// SSRF dial-time block wrapped in transport error on GET with query secrets.
		rtSSRF := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("%w: dialed %s", ssrf.ErrBlockedDestination, r.URL.String())
		})
		cl := NewClient(WithHTTPClient(&http.Client{Transport: rtSSRF}))
		wx, err := NewProvider(ProviderConfig{
			ID:           "wechat",
			ClientID:     "wx_app",
			ClientSecret: synthSecret,
			AuthURL:      "https://open.weixin.qq.com/connect/qrconnect",
			TokenURL:     "https://api.weixin.qq.com/sns/oauth2/access_token",
			UserInfoURL:  "https://api.weixin.qq.com/sns/userinfo",
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = cl.ExchangeCode(ctx, wx, ExchangeParams{Code: synthCode})
		assertNoSecretLeak(t, "wechat ssrf dial", err, secrets...)
		if !errors.Is(err, ErrTokenExchangeFailed) || !errors.Is(err, ErrSSRFBlocked) || !errors.Is(err, ssrf.ErrBlockedDestination) {
			t.Fatalf("wechat ssrf sentinels lost: %v", err)
		}
	})

	t.Run("ProviderReflectedErrorTextSanitized", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/std/token", "/apple/token":
				_, _ = w.Write([]byte(`{"error":"invalid_grant:` + synthBody + `"}`))
			case "/wx/token":
				_, _ = w.Write([]byte(`{"errcode":40029,"errmsg":"invalid code ` + synthBody + `"}`))
			case "/wx/userinfo":
				_, _ = w.Write([]byte(`{"errcode":40003,"errmsg":"invalid openid ` + synthBody + `"}`))
			case "/qq/token":
				_, _ = w.Write([]byte(`{"error":10001,"error_description":"bad code ` + synthBody + `"}`))
			case "/.well-known/openid-configuration":
				_, _ = w.Write([]byte(`{"issuer":"https://evil.example/` + synthBody + `"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cl := NewClient(WithAllowLoopback(true))

		std, _ := NewProvider(ProviderConfig{ID: "oidc-test", Kind: PresetOIDC, ClientID: "cid", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/std/token", UserInfoURL: srv.URL + "/u"}, WithProviderAllowLoopback(true))
		_, err := cl.ExchangeCode(ctx, std, ExchangeParams{Code: synthCode, RedirectURI: redir})
		assertNoSecretLeak(t, "std reflected error", err, secrets...)
		if !errors.Is(err, ErrTokenExchangeFailed) {
			t.Fatalf("want ErrTokenExchangeFailed, got %v", err)
		}

		ap, _ := NewProvider(ProviderConfig{ID: "apple", ClientID: "cid", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/apple/token", JWKSURL: srv.URL + "/k"}, WithProviderAllowLoopback(true))
		_, err = cl.ExchangeCode(ctx, ap, ExchangeParams{Code: synthCode, RedirectURI: redir})
		assertNoSecretLeak(t, "apple reflected error", err, secrets...)
		if !errors.Is(err, ErrTokenExchangeFailed) {
			t.Fatalf("want ErrTokenExchangeFailed, got %v", err)
		}

		wx, _ := NewProvider(ProviderConfig{ID: "wechat", ClientID: "wx", ClientSecret: synthSecret, AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/wx/token", UserInfoURL: srv.URL + "/wx/userinfo"}, WithProviderAllowLoopback(true))
		_, err = cl.ExchangeCode(ctx, wx, ExchangeParams{Code: synthCode})
		assertNoSecretLeak(t, "wechat reflected errmsg", err, secrets...)
		if !errors.Is(err, ErrTokenExchangeFailed) || !strings.Contains(err.Error(), "40029") {
			t.Fatalf("want ErrTokenExchangeFailed with errcode 40029, got %v", err)
		}
		_, err = cl.FetchUserInfo(ctx, wx, TokenResponse{AccessToken: synthToken, OpenID: "open1"}, FetchProfileOptions{})
		assertNoSecretLeak(t, "wechat userinfo reflected errmsg", err, secrets...)
		if !errors.Is(err, ErrUserInfoFailed) || !strings.Contains(err.Error(), "40003") {
			t.Fatalf("want ErrUserInfoFailed with errcode 40003, got %v", err)
		}

		qq, _ := NewProvider(ProviderConfig{ID: "qq", ClientID: "qq", ClientSecret: synthSecret, AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/qq/token", UserInfoURL: srv.URL + "/u"}, WithProviderAllowLoopback(true))
		_, err = cl.ExchangeCode(ctx, qq, ExchangeParams{Code: synthCode, RedirectURI: redir})
		assertNoSecretLeak(t, "qq reflected error_description", err, secrets...)
		if !errors.Is(err, ErrTokenExchangeFailed) || !strings.Contains(err.Error(), "10001") {
			t.Fatalf("want ErrTokenExchangeFailed with code 10001, got %v", err)
		}

		_, err = ParseAppleFormPost(url.Values{"error": {"err_" + synthBody}, "error_description": {synthBody}})
		assertNoSecretLeak(t, "apple form_post callback", err, secrets...)

		_, err = cl.DiscoverOIDC(ctx, srv.URL)
		assertNoSecretLeak(t, "oidc discovery issuer mismatch", err, secrets...)
		if !errors.Is(err, ErrInvalidProviderConfig) {
			t.Fatalf("want ErrInvalidProviderConfig, got %v", err)
		}
	})
}

func TestOAuthStrictJSONDecoding(t *testing.T) {
	ctx := context.Background()
	redir := "http://127.0.0.1:8080/cb"

	deep := strings.Repeat(`{"a":`, 70) + `1` + strings.Repeat(`}`, 70)
	var tokenBody, userBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_, _ = w.Write([]byte(tokenBody))
		case "/userinfo":
			_, _ = w.Write([]byte(userBody))
		case "/github/emails":
			_, _ = w.Write([]byte(`[]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cl := NewClient(WithAllowLoopback(true))
	oidcProv, _ := NewProvider(ProviderConfig{
		ID:          "oidc-strict",
		Kind:        PresetOIDC,
		ClientID:    "cid",
		AuthURL:     srv.URL + "/auth",
		TokenURL:    srv.URL + "/token",
		UserInfoURL: srv.URL + "/userinfo",
	}, WithProviderAllowLoopback(true))

	for _, tc := range []struct {
		name string
		body string
		want error
	}{
		{"trailing_value", `{"access_token":"ok"} {"extra":1}`, jsonx.ErrTrailingData},
		{"exact_duplicate_key", `{"access_token":"a","access_token":"b"}`, jsonx.ErrDuplicateKey},
		{"escaped_duplicate_key", `{"access_token":"a","\u0061ccess_token":"b"}`, jsonx.ErrDuplicateKey},
		{"simplefold_duplicate_key", `{"access_token":"a","acce\u017fs_token":"b"}`, jsonx.ErrDuplicateKey},
		{"top_level_null", `null`, jsonx.ErrNull},
		{"top_level_array", `["a"]`, jsonx.ErrObjectRequired},
		{"excessive_depth", deep, jsonx.ErrDepth},
		{"invalid_utf8", "{\"access_token\":\"\xff\"}", jsonx.ErrInvalidUTF8},
		{"empty", `   `, jsonx.ErrEmpty},
	} {
		t.Run("token/"+tc.name, func(t *testing.T) {
			tokenBody = tc.body
			_, err := cl.ExchangeCode(ctx, oidcProv, ExchangeParams{Code: "c", RedirectURI: redir})
			if !errors.Is(err, ErrTokenExchangeFailed) || !errors.Is(err, tc.want) {
				t.Fatalf("body=%q: got %v, want %v + %v", tc.body, err, ErrTokenExchangeFailed, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name string
		body string
		want error
	}{
		{"trailing_value", `{"sub":"u1"} 123`, jsonx.ErrTrailingData},
		{"exact_duplicate_key", `{"sub":"a","sub":"b"}`, jsonx.ErrDuplicateKey},
		{"escaped_duplicate_key", `{"sub":"a","\u0073ub":"b"}`, jsonx.ErrDuplicateKey},
		{"top_level_null", `null`, jsonx.ErrNull},
		{"excessive_depth", deep, jsonx.ErrDepth},
		{"invalid_utf8", "{\"sub\":\"\xff\"}", jsonx.ErrInvalidUTF8},
	} {
		t.Run("userinfo/"+tc.name, func(t *testing.T) {
			userBody = tc.body
			_, err := cl.FetchUserInfo(ctx, oidcProv, TokenResponse{AccessToken: "tok"}, FetchProfileOptions{})
			if !errors.Is(err, ErrUserInfoFailed) || !errors.Is(err, tc.want) {
				t.Fatalf("body=%q: got %v, want %v + %v", tc.body, err, ErrUserInfoFailed, tc.want)
			}
		})
	}

	// Preserve exact 64-bit integer precision for GitHub numeric IDs (> 2^53) via json.Number.
	ghProv, _ := NewProvider(ProviderConfig{
		ID:              "github",
		ClientID:        "cid",
		AuthURL:         srv.URL + "/auth",
		TokenURL:        srv.URL + "/token",
		UserInfoURL:     srv.URL + "/userinfo",
		GitHubEmailsURL: srv.URL + "/github/emails",
	}, WithProviderAllowLoopback(true))
	userBody = `{"id":9007199254740993,"login":"bigint"}`
	prof, err := cl.FetchUserInfo(ctx, ghProv, TokenResponse{AccessToken: "tok"}, FetchProfileOptions{})
	if err != nil || prof.Subject != "9007199254740993" {
		t.Fatalf("GitHub large numeric ID precision lost: prof=%+v err=%v", prof, err)
	}
}

func TestOAuthBlocksLoopbackSSRFByDefault(t *testing.T) {
	for _, u := range []string{
		"http://127.0.0.1:15000/config_dump",
		"http://localhost:6379/",
		"http://[::1]:8080/metrics",
	} {
		if err := ValidateEndpointURL(u); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("ValidateEndpointURL(%q) = %v, want ErrSSRFBlocked", u, err)
		}
	}
	if _, err := NewProvider(ProviderConfig{
		ID: "ssrf", Kind: PresetOIDC, ClientID: "c",
		AuthURL: "http://127.0.0.1:15000/a", TokenURL: "http://127.0.0.1:15000/t", UserInfoURL: "http://127.0.0.1:15000/u",
	}); !errors.Is(err, ErrInvalidProviderConfig) {
		t.Fatalf("NewProvider accepted loopback without opt-in: %v", err)
	}
}

func TestPayPalDoesNotCarryVerifiedAcrossEmails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"user_id": "pp_spoof",
			"name": "Spoofer",
			"emails": [
				{"value": "attacker@evil.test", "confirmed": true, "primary": false},
				{"value": "victim@corp.test", "confirmed": false, "primary": true}
			]
		}`))
	}))
	defer srv.Close()

	cl := NewClient(WithAllowLoopback(true))
	p, err := NewProvider(ProviderConfig{
		ID: "paypal", Kind: PresetPayPal, ClientID: "c", ClientSecret: "s",
		AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/t", UserInfoURL: srv.URL + "/u",
	}, WithProviderAllowLoopback(true))
	if err != nil {
		t.Fatal(err)
	}
	prof, err := cl.FetchUserInfo(context.Background(), p, TokenResponse{AccessToken: "tok"}, FetchProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Email == "victim@corp.test" && prof.EmailVerified {
		t.Fatalf("PayPal carried confirmed=true onto unconfirmed primary email: %+v", prof)
	}
	if prof.Email != "attacker@evil.test" || !prof.EmailVerified {
		t.Fatalf("expected confirmed email to win cleanly, got %+v", prof)
	}
}

func TestGenericOIDCVerifiesIDTokenNonceAndSanitizesAvatarURL(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	jwksBytes, _ := json.Marshal(map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "e": "AQAB",
		"n": base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
	}}})
	sign := func(claims map[string]any) string {
		hb, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1"})
		cb, _ := json.Marshal(claims)
		in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		d := sha256.Sum256([]byte(in))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, d[:])
		return in + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks":
			_, _ = w.Write(jwksBytes)
		case "/userinfo":
			_, _ = w.Write([]byte(`{"sub":"sub_1","email":"u@example.test","email_verified":true,"picture":"javascript:alert(1)"}`))
		}
	}))
	defer srv.Close()

	cl := NewClient(WithNow(func() time.Time { return now }), WithAllowLoopback(true))
	p, err := NewProvider(ProviderConfig{
		ID: "corp-oidc", Kind: PresetOIDC, ClientID: "cid", Issuer: "https://idp.example.test",
		AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/t", UserInfoURL: srv.URL + "/userinfo", JWKSURL: srv.URL + "/jwks",
	}, WithProviderAllowLoopback(true))
	if err != nil {
		t.Fatal(err)
	}

	goodTok := sign(map[string]any{"iss": "https://idp.example.test", "aud": "cid", "sub": "sub_1", "nonce": "n-ok", "exp": now.Add(time.Minute).Unix()})
	if _, err := cl.FetchUserInfo(context.Background(), p, TokenResponse{AccessToken: "at", IDToken: goodTok}, FetchProfileOptions{Nonce: "n-wrong"}); !errors.Is(err, ErrInvalidIDToken) {
		t.Fatalf("wrong nonce on generic OIDC expected ErrInvalidIDToken, got %v", err)
	}
	prof, err := cl.FetchUserInfo(context.Background(), p, TokenResponse{AccessToken: "at", IDToken: goodTok}, FetchProfileOptions{Nonce: "n-ok"})
	if err != nil {
		t.Fatalf("valid generic OIDC failed: %v", err)
	}
	if prof.AvatarURL != "" {
		t.Fatalf("javascript: AvatarURL was not stripped: %q", prof.AvatarURL)
	}
}
