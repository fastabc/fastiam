package identity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain/identity"
	httpid "github.com/fastabc/fastiam/httpapi/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store/kv"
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

func TestSelfServiceRequiresSessionAndOwnership(t *testing.T) {
	ctx := t.Context()
	st := kv.NewStore(kv.NewMemoryBackend())
	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{
		SigningKeyID: "k1", SigningSecret: "0123456789abcdef0123456789abcdef",
		Hasher: password.PBKDF2Hasher{Iterations: 1000},
	})
	if err != nil {
		t.Fatal(err)
	}
	const realm = identity.SystemRealmID
	owner, _, err := auth.BootstrapSystemOwner(ctx, "owner@example.test", "StrongPass-2026!", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	login, err := auth.Login(ctx, identity.LoginInput{RealmID: realm, Identifier: owner.Email, Password: "StrongPass-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, identity.Account{ID: "other", RealmID: realm, Email: "other@example.test", Kind: identity.AccountKindHuman}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, identity.Session{ID: "other-session", RealmID: realm, AccountID: "other", TokenHash: "other-hash", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, otherPAT, err := auth.IssuePAT(ctx, identity.TokenSpec{RealmID: realm, AccountID: "other", Name: "other"})
	if err != nil {
		t.Fatal(err)
	}
	pat, ownPAT, err := auth.IssuePAT(ctx, identity.TokenSpec{RealmID: realm, AccountID: owner.ID, Name: "limited", Permissions: []string{"app:doc.read"}})
	if err != nil {
		t.Fatal(err)
	}
	passwords, err := auth.ListCredentials(ctx, realm, owner.ID, identity.CredentialTypePassword)
	if err != nil || len(passwords) != 1 {
		t.Fatalf("expected one password: %v", err)
	}
	h, err := httpid.NewHandler(httpid.Config{RealmID: realm, Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	request := func(token, method, path string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, "https://iam.example.test/auth/"+path, strings.NewReader(`{"name":"new"}`))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s %s: got %d, want %d", method, path, w.Code, want)
		}
	}
	request(pat, "GET", "me", 200)
	request(pat, "POST", "tokens", 403)
	request(pat, "GET", "tokens", 403)
	request(pat, "GET", "sessions", 403)
	request(pat, "POST", "mfa/enroll", 403)
	request(login.Token, "DELETE", "sessions/other-session", 403)
	request(login.Token, "DELETE", "tokens/"+otherPAT.ID, 403)
	request(login.Token, "DELETE", "tokens/"+passwords[0].ID, 403)
	request(login.Token, "DELETE", "tokens/missing", 403)
	if s, err := st.GetSession(ctx, realm, "other-session"); err != nil || s.RevokedAt != nil {
		t.Errorf("other session changed: %v", err)
	}
	for _, id := range []string{otherPAT.ID, passwords[0].ID} {
		if c, err := st.GetCredential(ctx, realm, id); err != nil || c.RevokedAt != nil {
			t.Errorf("protected credential changed: %v", err)
		}
	}
	if creds, err := auth.ListCredentials(ctx, realm, owner.ID, identity.CredentialTypePAT); err != nil || len(creds) != 1 {
		t.Errorf("unexpected PAT issuance: count=%d err=%v", len(creds), err)
	}
	request(login.Token, "DELETE", "tokens/"+ownPAT.ID, 204)
	request(pat, "GET", "me", 401)
	request(login.Token, "DELETE", "sessions/"+login.Session.ID, 204)
	request(login.Token, "GET", "me", 401)
}
