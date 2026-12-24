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
	"testing"
	"time"
)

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
