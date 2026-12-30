package identity_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/admin"
	httpid "github.com/fastabc/fastiam/httpapi/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store/memory"
)

func TestIdentityCapabilitiesAndDisableOAuthLinking(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{
		SigningKeyID:  "k1",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Hasher:        password.PBKDF2Hasher{Iterations: 1000},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Realms().EnsureSystemRealm(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.BootstrapSystemOwner(ctx, "caps@example.test", "StrongPass-2026!", "Caps"); err != nil {
		t.Fatal(err)
	}
	sess, err := auth.Login(ctx, identity.LoginInput{
		RealmID:    identity.SystemRealmID,
		Identifier: "caps@example.test",
		Password:   "StrongPass-2026!",
		HTTPS:      true,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("default capabilities mount tokens and oauth links", func(t *testing.T) {
		h, err := httpid.NewHandler(httpid.Config{RealmID: identity.SystemRealmID, Auth: auth})
		if err != nil {
			t.Fatal(err)
		}
		caps := h.Capabilities()
		want := httpid.AuthCapabilities{
			CookieOnly:            false,
			ProfileWriteEnabled:   false,
			PasswordChangeEnabled: false,
			RegistrationEnabled:   true,
			InvitationEnabled:     false,
			PersonalTokensEnabled: true,
			OAuthLinkingEnabled:   true,
			PasswordEnabled:       true,
			MFAEnabled:            true,
		}
		if caps != want {
			t.Fatalf("Capabilities() = %+v, want %+v", caps, want)
		}
		for _, path := range []string{"/auth/tokens", "/auth/oauth/links"} {
			req := httptest.NewRequest(http.MethodGet, "https://iam.example.test"+path, nil)
			req.Header.Set("Authorization", "Bearer "+sess.Token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusNotFound {
				t.Errorf("GET %s returned 404 when enabled", path)
			}
		}
	})

	t.Run("closed workforce disables tokens and oauth links", func(t *testing.T) {
		h, err := httpid.NewHandler(httpid.Config{
			RealmID:               identity.SystemRealmID,
			Auth:                  auth,
			CookieOnly:            true,
			EnableProfileWrite:    true,
			EnablePasswordChange:  true,
			DisableSelfRegister:   true,
			DisablePersonalTokens: true,
			DisableOAuthLinking:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		caps := h.Capabilities()
		want := httpid.AuthCapabilities{
			CookieOnly:            true,
			ProfileWriteEnabled:   true,
			PasswordChangeEnabled: true,
			RegistrationEnabled:   false,
			InvitationEnabled:     false,
			PersonalTokensEnabled: false,
			OAuthLinkingEnabled:   false,
			PasswordEnabled:       true,
			MFAEnabled:            true,
		}
		if caps != want {
			t.Fatalf("Capabilities() = %+v, want %+v", caps, want)
		}
		for _, tc := range []struct{ method, path, body string }{
			{http.MethodGet, "/auth/tokens", ""},
			{http.MethodPost, "/auth/tokens", `{"name":"x"}`},
			{http.MethodGet, "/auth/oauth/links", ""},
			{http.MethodPost, "/auth/oauth/links/github/start", `{}`},
			{http.MethodPost, "/auth/oauth/links/complete", `{"ticket":"t"}`},
			{http.MethodDelete, "/auth/oauth/links/github", ""},
		} {
			req := httptest.NewRequest(tc.method, "https://iam.example.test"+tc.path, bytes.NewBufferString(tc.body))
			req.Header.Set("Authorization", "Bearer "+sess.Token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s = %d, want 404", tc.method, tc.path, rec.Code)
			}
		}
	})

	t.Run("invitation flag reflects attached authorizer", func(t *testing.T) {
		rt, err := fastiam.NewSingleRealm(memory.New(), fastiam.SingleRealmConfig{
			RealmID:       identity.SystemRealmID,
			SigningKeyID:  "k2",
			SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
			Hasher:        password.PBKDF2Hasher{Iterations: 1000},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rt.Close() })
		adm, err := admin.NewHandler(admin.Config{Runtime: rt})
		if err != nil {
			t.Fatal(err)
		}
		h, err := httpid.NewHandler(httpid.Config{
			RealmID:             identity.SystemRealmID,
			Auth:                rt.Identity,
			DisableSelfRegister: true,
			Invitations:         adm.Invitations(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if caps := h.Capabilities(); !caps.InvitationEnabled || caps.RegistrationEnabled {
			t.Fatalf("unexpected invitation capabilities: %+v", caps)
		}
	})
}
