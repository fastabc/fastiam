package oauth2

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	if prof, err := verifyIDTokenWithPolicy(context.Background(), nil, doc.JWKSURI, srv.URL, "client-1", "", esToken, now, false, true); err != nil || prof.Subject != "user-42" {
		t.Fatalf("ES256 VerifyIDToken: %+v err=%v", prof, err)
	}

	edToken := makeToken("EdDSA", "ed-1", func(in []byte) []byte {
		return ed25519.Sign(edPriv, in)
	})
	if prof, err := verifyIDTokenWithPolicy(context.Background(), nil, doc.JWKSURI, srv.URL, "client-1", "", edToken, now, false, true); err != nil || prof.Email != "u@example.test" || !prof.EmailVerified {
		t.Fatalf("EdDSA VerifyIDToken: %+v err=%v", prof, err)
	}
}
