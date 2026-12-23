package identity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain/identity"
	httpid "github.com/fastabc/fastiam/httpapi/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store/memory"
)

func TestIdentityHandlerLoginMeSessionTokenFlow(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{
		SigningKeyID:  "k1",
		SigningSecret: "0123456789abcdef0123456789abcdef",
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
	var out identity.AuthResult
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
