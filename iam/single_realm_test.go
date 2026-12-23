package iam_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store/memory"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

func TestSingleRealmCookieAuthenticationMatchesGeneralSelection(t *testing.T) {
	f := newAuthFixture(t)
	const pass = "TempAdmin-2026!"
	owner := f.bootstrapOwner("one-realm@example.test", pass, "Owner")
	res, err := f.svc.Login(t.Context(), domainid.LoginInput{
		RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: pass, HTTPS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://console.example.test/", nil).WithContext(t.Context())
	req.AddCookie(res.Cookie)
	single := domainid.NewRealmSet(domainid.SystemRealmID)
	general := domainid.NewRealmSet(domainid.SystemRealmID, "unused-realm")
	for _, allowed := range []domainid.RealmSet{single, general} {
		p, present, err := f.svc.AuthenticateAllowedRealms(req, allowed)
		if err != nil || !present || p.AccountID != owner.ID || p.RealmID != domainid.SystemRealmID || p.SessionID == "" {
			t.Fatalf("valid realm cookie: account=%q realm=%q present=%v err=%v", p.AccountID, p.RealmID, present, err)
		}
		explicit := req.Clone(req.Context())
		explicit.Header.Set("Authorization", "Bearer invalid")
		if p, got, err := f.svc.AuthenticateAllowedRealms(explicit, allowed); err == nil || !got || p.AccountID != "" {
			t.Fatalf("invalid explicit token must take priority: account=%q present=%v err=%v", p.AccountID, got, err)
		}
	}
	if p, present, err := f.svc.AuthenticateAllowedRealms(req, domainid.RealmSet{}); err != nil || present || p.AccountID != "" {
		t.Fatalf("disabled realm in the allowlist was read: account=%q present=%v err=%v", p.AccountID, present, err)
	}
}

func BenchmarkSingleRealmWithoutCookie(b *testing.B) {
	store := memory.New()
	svc, err := identity.NewAuthService(store, nil, testAuthConfig())
	if err != nil {
		b.Fatal(err)
	}
	if _, err := svc.Realms().EnsureSystemRealm(b.Context(), ""); err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://console.example.test/", nil).WithContext(b.Context())
	allowed := domainid.NewRealmSet(domainid.SystemRealmID)
	if _, found, err := svc.AuthenticateAllowedRealms(req, allowed); err != nil || found {
		b.Fatalf("warm realm: found=%v err=%v", found, err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, found, err := svc.AuthenticateAllowedRealms(req, allowed); err != nil || found {
			b.Fatalf("anonymous path: found=%v err=%v", found, err)
		}
	}
}
