package oauth2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDiscoverOIDCAndMultiAlgIDToken(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	pad32 := func(b []byte) []byte {
		if len(b) >= 32 {
			return b
		}
		out := make([]byte, 32)
		copy(out[32-len(b):], b)
		return out
	}

	var srvURL string
	jwksJSON, _ := json.Marshal(map[string]any{
		"keys": []map[string]any{
			{
				"kty": "EC", "kid": "ec-1", "use": "sig", "alg": "ES256", "crv": "P-256",
				"x": base64.RawURLEncoding.EncodeToString(pad32(ecPriv.PublicKey.X.Bytes())),
				"y": base64.RawURLEncoding.EncodeToString(pad32(ecPriv.PublicKey.Y.Bytes())),
			},
			{
				"kty": "OKP", "kid": "ed-1", "use": "sig", "alg": "EdDSA", "crv": "Ed25519",
				"x": base64.RawURLEncoding.EncodeToString(edPub),
			},
		},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(OIDCDiscovery{
				Issuer:                srvURL,
				AuthorizationEndpoint: srvURL + "/auth",
				TokenEndpoint:         srvURL + "/token",
				UserInfoEndpoint:      srvURL + "/userinfo",
				JWKSURI:               srvURL + "/jwks",
			})
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwksJSON)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	cl := NewClient(WithNow(func() time.Time { return now }), WithAllowLoopback(true))
	doc, err := cl.DiscoverOIDC(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("DiscoverOIDC: %v", err)
	}
	if doc.JWKSURI != srv.URL+"/jwks" {
		t.Fatalf("unexpected JWKS URI: %+v", doc)
	}

	makeToken := func(alg, kid string, sign func([]byte) []byte) string {
		hb, _ := json.Marshal(map[string]any{"alg": alg, "kid": kid})
		cb, _ := json.Marshal(map[string]any{
			"iss": srv.URL, "aud": "client-1", "sub": "user-42",
			"email": "u@example.test", "email_verified": true, "exp": now.Add(time.Minute).Unix(),
		})
		in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		return in + "." + base64.RawURLEncoding.EncodeToString(sign([]byte(in)))
	}

	esToken := makeToken("ES256", "ec-1", func(in []byte) []byte {
		d := sha256.Sum256(in)
		r, s, err := ecdsa.Sign(rand.Reader, ecPriv, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return append(pad32(r.Bytes()), pad32(s.Bytes())...)
	})
	if prof, err := cl.VerifyIDToken(context.Background(), doc.JWKSURI, srv.URL, "client-1", "", esToken); err != nil || prof.Subject != "user-42" {
		t.Fatalf("ES256 VerifyIDToken: %+v err=%v", prof, err)
	}

	edToken := makeToken("EdDSA", "ed-1", func(in []byte) []byte {
		return ed25519.Sign(edPriv, in)
	})
	if prof, err := cl.VerifyIDToken(context.Background(), doc.JWKSURI, srv.URL, "client-1", "", edToken); err != nil || prof.Email != "u@example.test" || !prof.EmailVerified {
		t.Fatalf("EdDSA VerifyIDToken: %+v err=%v", prof, err)
	}
}

func TestDiscoveryAuthorizationCodeMetadata(t *testing.T) {
	const issuer = "https://idp.example.test"
	for _, tc := range []struct {
		name    string
		change  func(*OIDCDiscovery)
		wantErr bool
	}{
		{"userinfo optional", func(*OIDCDiscovery) {}, false},
		{"issuer must match exactly", func(d *OIDCDiscovery) { d.Issuer += " " }, true},
		{"authorization required", func(d *OIDCDiscovery) { d.AuthorizationEndpoint = "" }, true},
		{"token required", func(d *OIDCDiscovery) { d.TokenEndpoint = "" }, true},
		{"jwks required", func(d *OIDCDiscovery) { d.JWKSURI = "" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := OIDCDiscovery{Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys"}
			tc.change(&doc)
			body, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			c := NewClient(WithHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})}))
			_, err = c.DiscoverOIDC(t.Context(), issuer)
			if tc.wantErr && !errors.Is(err, ErrInvalidProviderConfig) || !tc.wantErr && err != nil {
				t.Fatalf("DiscoverOIDC error: %v", err)
			}
		})
	}
}

func TestMetadataCacheLifetime(t *testing.T) {
	for _, tc := range []struct {
		parts []string
		want  time.Duration
	}{
		{nil, defaultMetadataTTL},
		{[]string{"max-age=0"}, 0},
		{[]string{"max-age=30"}, 30 * time.Second},
		{[]string{"max-age=3600, no-cache"}, 0},
		{[]string{"max-age=3600", "NO-STORE"}, 0},
		{[]string{"max-age=300", "max-age=60"}, time.Minute},
		{[]string{"max-age=18446744073709551615"}, maxMetadataCacheTTL},
	} {
		h := http.Header{}
		for _, part := range tc.parts {
			h.Add("Cache-Control", part)
		}
		if got := cacheTTLFromHeaders(h); got != tc.want {
			t.Errorf("%v: got %v, want %v", tc.parts, got, tc.want)
		}
	}
}

func TestMetadataNoStoreNotRetained(t *testing.T) {
	const issuer = "https://oidc.example.test"
	count := map[string]int{}
	client := NewClient(WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		p := r.URL.Path
		count[p]++
		body := `{"issuer":"https://oidc.example.test","authorization_endpoint":"https://oidc.example.test/auth","token_endpoint":"https://oidc.example.test/token","jwks_uri":"https://oidc.example.test/jwks"}`
		if p == "/jwks" {
			body = `{"keys":[]}`
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Cache-Control": {"max-age=600", "no-store"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}))
	for range 2 {
		if _, err := client.DiscoverOIDC(t.Context(), issuer); err != nil {
			t.Fatal(err)
		}
		if _, _, cached, err := client.getJWKSKeys(t.Context(), issuer+"/jwks", false); err != nil || cached {
			t.Fatalf("jwks: cached=%v err=%v", cached, err)
		}
	}
	if count["/.well-known/openid-configuration"] != 2 || count["/jwks"] != 2 || len(client.discoveryCache) != 0 || len(client.jwksCache) != 0 {
		t.Fatalf("requests %v, cache entries discovery=%d jwks=%d", count, len(client.discoveryCache), len(client.jwksCache))
	}
}
