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

func TestAzureADB2CVerifiesIDTokenEvenWithUserInfoURL(t *testing.T) {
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
			_, _ = w.Write([]byte(`{"sub":"sub_1","email":"b2c@example.test","email_verified":true}`))
		}
	}))
	defer srv.Close()

	cl := NewClient(WithNow(func() time.Time { return now }), WithAllowLoopback(true))
	p, err := NewProvider(ProviderConfig{
		ID: "b2c", Kind: PresetAzureADB2C, ClientID: "cid", Issuer: "https://b2c.example.test",
		AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/t", UserInfoURL: srv.URL + "/userinfo", JWKSURL: srv.URL + "/jwks",
	}, WithProviderAllowLoopback(true))
	if err != nil {
		t.Fatal(err)
	}
	good := sign(map[string]any{"iss": "https://b2c.example.test", "aud": "cid", "sub": "sub_1", "nonce": "n1", "exp": now.Add(time.Minute).Unix()})
	badSig := good[:len(good)-2] + "AA"
	wrongSub := sign(map[string]any{"iss": "https://b2c.example.test", "aud": "cid", "sub": "sub_other", "nonce": "n1", "exp": now.Add(time.Minute).Unix()})

	for _, tc := range []struct {
		name  string
		token string
		nonce string
		ok    bool
	}{
		{"valid", good, "n1", true},
		{"bad signature", badSig, "n1", false},
		{"wrong nonce", good, "n2", false},
		{"wrong sub", wrongSub, "n1", false},
		{"stripped id_token", "", "n1", false},
	} {
		_, err := cl.FetchUserInfo(context.Background(), p, TokenResponse{AccessToken: "at", IDToken: tc.token}, FetchProfileOptions{Nonce: tc.nonce})
		if tc.ok && err != nil {
			t.Errorf("%s: unexpected error %v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, ErrInvalidIDToken) {
			t.Errorf("%s: got %v, want ErrInvalidIDToken", tc.name, err)
		}
	}
}
