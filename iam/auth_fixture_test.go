package iam_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/store/memory"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
)

func testAuthConfig() identity.AuthConfig {
	return identity.AuthConfig{
		SigningKeyID:   "k1",
		SigningSecret:  []byte("test-signing-secret-0123456789abcdef0123456789"),
		TOTPIssuer:     "FastIAMTest",
		LoginRateLimit: 100,
	}
}

func fastTestAuthConfig(nowFn func() time.Time) identity.AuthConfig {
	cfg := testAuthConfig()
	cfg.Hasher = password.PBKDF2Hasher{Iterations: 1000}
	cfg.Now = nowFn
	return cfg
}

type authFixture struct {
	t   *testing.T
	ctx context.Context
	st  *memory.Store
	svc *identity.AuthService
	now time.Time
}

func newAuthFixture(t *testing.T, mutateCfg ...func(*identity.AuthConfig)) *authFixture {
	t.Helper()
	f := &authFixture{t: t, ctx: context.Background(), st: memory.New(), now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	cfg := fastTestAuthConfig(func() time.Time { return f.now })
	for _, fn := range mutateCfg {
		fn(&cfg)
	}
	svc, err := identity.NewAuthService(f.st, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

func (f *authFixture) bootstrapOwner(email, pass, name string) domainid.Account {
	f.t.Helper()
	owner, _, err := f.svc.BootstrapSystemOwner(f.ctx, email, pass, name)
	if err != nil {
		f.t.Fatal(err)
	}
	return owner
}

func (f *authFixture) ensureSystemRealm() {
	f.t.Helper()
	if _, err := f.svc.Realms().EnsureSystemRealm(f.ctx, ""); err != nil {
		f.t.Fatal(err)
	}
}

func (f *authFixture) createRealm(id, rootScope string, boundary []string, selfReg bool, defaultRoles ...string) domainid.Realm {
	f.t.Helper()
	_ = f.st.CreateScopeNode(f.ctx, authz.ScopeNode{ID: authz.RootScopeID, Kind: "platform", Slug: "root", Name: "Root"})
	if err := f.st.CreateScopeNode(f.ctx, authz.ScopeNode{
		ID: rootScope, ParentID: authz.RootScopeID, Path: "/root/" + rootScope, Depth: 1, Kind: "org", Slug: id, Name: id,
	}); err != nil && !errors.Is(err, domain.ErrConflict) {
		f.t.Fatal(err)
	}
	pol := domainid.DefaultAuthPolicy()
	pol.SelfRegisterEnabled = selfReg
	pol.DefaultRoleIDs = defaultRoles
	rm, err := f.svc.Realms().CreateRealm(f.ctx, domainid.RealmSpec{
		ID: id, Name: id, RootScopeID: rootScope, Boundary: boundary, AuthPolicy: &pol,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return rm
}
