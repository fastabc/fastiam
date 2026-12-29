package iam_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
	store "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

type lifecycleErrorStore struct {
	store.Store
	revisionErr error
	writeErr    error
	readErr     error
}

type lifecycleErrorTx struct {
	store.Store
	readErr error
}

func (s *lifecycleErrorTx) GetSessionByTokenHash(ctx context.Context, hash string) (domainid.Session, error) {
	if s.readErr != nil {
		return domainid.Session{}, s.readErr
	}
	return s.Store.GetSessionByTokenHash(ctx, hash)
}
func (s *lifecycleErrorStore) PolicyVersion(ctx context.Context) (int64, error) {
	if s.revisionErr != nil {
		return 0, s.revisionErr
	}
	return s.Store.PolicyVersion(ctx)
}
func (s *lifecycleErrorStore) WithTx(ctx context.Context, fn func(store.Store) error) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	return s.Store.WithTx(ctx, func(tx store.Store) error { return fn(&lifecycleErrorTx{Store: tx, readErr: s.readErr}) })
}

func TestLogoutReportsBackendFailure(t *testing.T) {
	ctx := t.Context()
	st := &lifecycleErrorStore{Store: memory.New()}
	t.Cleanup(func() { _ = st.Close() })
	svc, err := identity.NewAuthService(st, nil, fastTestAuthConfig(time.Now))
	if err != nil {
		t.Fatal(err)
	}
	const pass = "SyntheticCredential!1"
	acc, _, err := svc.BootstrapSystemOwner(ctx, "logout@example.test", pass, "Test")
	if err != nil {
		t.Fatal(err)
	}
	login, err := svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: acc.Email, Password: pass, HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	unavailable := errors.New("synthetic storage unavailable")
	for _, fail := range []struct {
		name   string
		target *error
	}{{"transaction", &st.writeErr}, {"lookup", &st.readErr}} {
		t.Run(fail.name, func(t *testing.T) {
			*fail.target = unavailable
			defer func() { *fail.target = nil }()
			if c, err := svc.Logout(ctx, domainid.SystemRealmID, login.Token, true); !errors.Is(err, unavailable) || c != nil {
				t.Fatalf("logout failure not propagated: cookie returned=%v err=%v", c != nil, err)
			}
		})
	}
	if c, err := svc.Logout(ctx, domainid.SystemRealmID, login.Token, true); err != nil || c == nil || c.MaxAge != -1 {
		t.Fatalf("logout: cookie=%v err=%v", c != nil, err)
	}
	// Retrying a successfully completed logout remains harmless.
	if c, err := svc.Logout(ctx, domainid.SystemRealmID, login.Token, true); err != nil || c == nil || c.MaxAge != -1 {
		t.Fatalf("logout retry: cookie=%v err=%v", c != nil, err)
	}
}

func TestCookieRealmLookupReportsBackendFailure(t *testing.T) {
	ctx := t.Context()
	st := &lifecycleErrorStore{Store: memory.New()}
	t.Cleanup(func() { _ = st.Close() })
	svc, err := identity.NewAuthService(st, nil, fastTestAuthConfig(time.Now))
	if err != nil {
		t.Fatal(err)
	}
	rm, err := svc.Realms().EnsureSystemRealm(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	unavailable := errors.New("synthetic storage unavailable")
	st.revisionErr = unavailable
	req := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil).WithContext(ctx)
	req.AddCookie(&http.Cookie{Name: identity.DefaultSessionBindingResolver{}.CookieName(ctx, rm, true), Value: "local-fixture"})
	if _, _, err := svc.AuthenticateAllowedRealms(req, domainid.NewRealmSet(rm.ID)); !errors.Is(err, unavailable) {
		t.Fatalf("realm lookup error swallowed: %v", err)
	}
}

// A value adapter may own non-comparable host metadata and still implement Store.
// Ordinary session authentication must support it without panicking.
type nonComparableLifecycleStore struct {
	store.Store
	hostMetadata []string
}

func TestSessionAuthAcceptsNonComparableStoreAdapter(t *testing.T) {
	ctx := t.Context()
	st := nonComparableLifecycleStore{Store: memory.New(), hostMetadata: []string{"fixture"}}
	t.Cleanup(func() { _ = st.Close() })
	svc, err := identity.NewAuthService(st, nil, fastTestAuthConfig(time.Now))
	if err != nil {
		t.Fatal(err)
	}
	const pass = "SyntheticCredential!1"
	acc, _, err := svc.BootstrapSystemOwner(ctx, "adapter@example.test", pass, "Test")
	if err != nil {
		t.Fatal(err)
	}
	login, err := svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: acc.Email, Password: pass, HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("non-comparable adapter panicked: %v", r)
		}
	}()
	p, _, err := svc.AuthenticateSession(ctx, domainid.SystemRealmID, login.Token)
	if err != nil || p.AccountID != acc.ID {
		t.Fatalf("session auth account=%q err=%v", p.AccountID, err)
	}
}
