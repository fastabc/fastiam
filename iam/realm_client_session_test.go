package iam_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/ldap"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

func TestRealmRegistryCookiePathCacheSeedOrderingAndGuards(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	for _, n := range []authz.ScopeNode{
		{ID: authz.RootScopeID, Kind: authz.ScopeKindPlatform, Slug: "root", Name: "Root"},
		{ID: "scope_cust", ParentID: authz.RootScopeID, Kind: "org", Slug: "cust", Name: "Customers"},
		{ID: "scope_alpha", ParentID: authz.RootScopeID, Kind: "org", Slug: "alpha", Name: "Alpha"},
	} {
		_ = st.CreateScopeNode(ctx, n)
	}
	reg1, reg2 := identity.NewRealmRegistry(st), identity.NewRealmRegistry(st)

	sys, err := reg1.EnsureSystemRealm(ctx, "")
	if err != nil || sys.ID != domainid.SystemRealmID || !sys.System || sys.SessionPolicy.CookiePath != "/" {
		t.Fatalf("EnsureSystemRealm: %+v err=%v", sys, err)
	}
	if identity.NormalizeCookiePath("/admin") != "/admin/" || identity.NormalizeCookiePath("/admin/") != "/admin/" {
		t.Fatal("NormalizeCookiePath failed")
	}
	if sys2, err := identity.NewRealmRegistry(memory.New()).EnsureSystemRealm(ctx, "/console"); err != nil || sys2.SessionPolicy.CookiePath != "/console/" {
		t.Fatalf("CookiePath /console: %q err=%v", sys2.SessionPolicy.CookiePath, err)
	}

	for _, bad := range [][]string{
		nil, {}, {"*"}, {"iam:accounts.read"}, {"realm:manage"}, {"scope:nodes.write"},
		{"system:settings.write"}, {"audit:logs.read"}, {"client:apps.read"}, {"client:*"},
		{"idp:providers.write"}, {"idp:*"}, {"IAM:UPPER"},
	} {
		if _, err := reg1.CreateRealm(ctx, domainid.RealmSpec{ID: "bad", Name: "Bad", RootScopeID: "scope_app", Boundary: bad}); !errors.Is(err, identity.ErrInvalidBoundary) {
			t.Errorf("boundary %v: got %v", bad, err)
		}
	}

	seeded, created, err := reg1.SeedRealmIfAbsent(ctx, domainid.RealmSpec{
		ID: "customers", Name: "Customers Initial", RootScopeID: "scope_cust", Boundary: []string{"orders:items.read", "orders:items.write"},
	})
	if err != nil || !created || seeded.Name != "Customers Initial" {
		t.Fatalf("SeedRealmIfAbsent: created=%v realm=%+v err=%v", created, seeded, err)
	}
	cached, err := reg2.Get(ctx, "customers")
	if err != nil || cached.Name != "Customers Initial" {
		t.Fatalf("reg2.Get warm: %+v err=%v", cached, err)
	}
	cached.Name = "Customers Runtime Renamed"
	cached.AuthPolicy.SelfRegisterEnabled = true
	if _, err := reg1.UpdateRealm(ctx, cached); err != nil {
		t.Fatal(err)
	}
	if fresh, err := reg2.Get(ctx, "customers"); err != nil || fresh.Name != "Customers Runtime Renamed" || !fresh.AuthPolicy.SelfRegisterEnabled {
		t.Fatalf("stale reg2 cache: %+v err=%v", fresh, err)
	}
	if afterSeed, created2, err := reg2.SeedRealmIfAbsent(ctx, domainid.RealmSpec{
		ID: "customers", Name: "Should Not Overwrite", RootScopeID: "scope_cust", Boundary: []string{"orders:items.read"},
	}); err != nil || created2 || afterSeed.Name != "Customers Runtime Renamed" || !afterSeed.AuthPolicy.SelfRegisterEnabled {
		t.Fatalf("SeedRealmIfAbsent overwrote runtime edits: created=%v realm=%+v err=%v", created2, afterSeed, err)
	}

	// List sorts system first then lexicographically.
	_, _ = reg1.CreateRealm(ctx, domainid.RealmSpec{ID: "alpha", Name: "Alpha", RootScopeID: "scope_alpha", Boundary: []string{"alpha:items.read"}})
	if list, err := reg1.List(ctx); err != nil || len(list) != 3 || list[0].ID != domainid.SystemRealmID || list[1].ID != "alpha" || list[2].ID != "customers" {
		t.Fatalf("List order: %+v err=%v", list, err)
	}

	// System realm immutable; business realm delete invalidates reg2 cache.
	if err := reg1.DeleteRealm(ctx, domainid.SystemRealmID); !errors.Is(err, identity.ErrSystemRealmImmutable) {
		t.Fatalf("delete system: %v", err)
	}
	sysDis := sys.Clone()
	sysDis.Enabled = false
	if _, err := reg1.UpdateRealm(ctx, sysDis); !errors.Is(err, identity.ErrSystemRealmImmutable) {
		t.Fatalf("disable system: %v", err)
	}
	if err := reg1.DeleteRealm(ctx, "customers"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg2.Get(ctx, "customers"); !errors.Is(err, identity.ErrRealmNotFound) {
		t.Fatalf("deleted realm visible: %v", err)
	}
}

type countingRealmStore struct {
	storage.Store
	delay     time.Duration
	listCalls atomic.Int64
}

type countingRealmSnapshot struct {
	storage.Store
	parent *countingRealmStore
}

func (c *countingRealmSnapshot) ListRealms(ctx context.Context) ([]domainid.Realm, error) {
	c.parent.listCalls.Add(1)
	if c.parent.delay > 0 {
		select {
		case <-time.After(c.parent.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return c.Store.ListRealms(ctx)
}

func (c *countingRealmStore) WithSnapshot(ctx context.Context, fn func(storage.Store) error) error {
	return c.Store.WithSnapshot(ctx, func(tx storage.Store) error {
		return fn(&countingRealmSnapshot{Store: tx, parent: c})
	})
}

func (c *countingRealmStore) ListRealms(ctx context.Context) ([]domainid.Realm, error) {
	return (&countingRealmSnapshot{Store: c.Store, parent: c}).ListRealms(ctx)
}

func TestRealmRetirementRollbackSingleflightAndUpdateGuard(t *testing.T) {
	ctx := t.Context()
	// 1. Retirement persistence across reopen + rollback safety + detached record rejection.
	var st storage.Store = memory.New()
	_ = st.CreateScopeNode(ctx, authz.ScopeNode{ID: authz.RootScopeID, Kind: authz.ScopeKindPlatform, Slug: "root", Name: "Root"})
	openFile := func() storage.Store { return st }
	t.Cleanup(func() { _ = st.Close() })
	reg := identity.NewRealmRegistry(st)
	disabled := false
	spec := domainid.RealmSpec{ID: "customers", Name: "Customers", RootScopeID: "root", Boundary: []string{"shop:items.read"}, Enabled: &disabled}
	if r, created, err := reg.SeedRealmIfAbsent(ctx, spec); err != nil || !created || r.Enabled {
		t.Fatalf("seed disabled realm: %+v created=%t err=%v", r, created, err)
	}
	abort := errors.New("cancel")
	if _, err := st.WithPolicyTx(ctx, func(tx storage.Store) error {
		if _, err := reg.DeleteRealmOnTx(ctx, tx, spec.ID); err != nil {
			return err
		}
		return abort
	}); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if r, err := st.GetRealm(ctx, spec.ID); err != nil || r.Enabled {
		t.Fatalf("rollback lost disabled realm: %v", err)
	}
	if err := reg.DeleteRealm(ctx, spec.ID); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	st = openFile()
	reg = identity.NewRealmRegistry(st)
	version, _ := st.PolicyVersion(ctx)
	if r, created, err := reg.SeedRealmIfAbsent(ctx, spec); err != nil || created || r.ID != "" {
		t.Fatalf("retired realm re-seeded: id=%q created=%t err=%v", r.ID, created, err)
	}
	if _, err := reg.CreateRealm(ctx, spec); !errors.Is(err, storage.ErrRealmRetired) || !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("retired id reused: %v", err)
	}
	if _, err := reg.Get(ctx, spec.ID); !errors.Is(err, identity.ErrRealmNotFound) {
		t.Fatalf("retired realm visible: %v", err)
	}
	if next, err := st.PolicyVersion(ctx); err != nil || next != version {
		t.Fatalf("version drifted %d -> %d (%v)", version, next, err)
	}
	_ = st.UpsertRole(ctx, authz.PolicyRole{ID: "detached", RealmID: "unowned", ScopeID: "root"})
	spec.ID = "unowned"
	if _, created, err := reg.SeedRealmIfAbsent(ctx, spec); created || !errors.Is(err, storage.ErrRealmNotEmpty) {
		t.Fatalf("seed adopted detached record: %v", err)
	}

	// 2. Singleflight + NotifyPolicyVersion coalesces 100 concurrent Gets into 1 ListRealms call.
	raw := memory.New()
	counted := &countingRealmStore{Store: raw, delay: 20 * time.Millisecond}
	regSF := identity.NewRealmRegistry(counted)
	_, _ = regSF.EnsureSystemRealm(ctx, "")
	_, _ = regSF.Get(ctx, domainid.SystemRealmID)
	counted.listCalls.Store(0)
	rev, _ := raw.BumpPolicyVersion(ctx)
	regSF.NotifyPolicyVersion(rev)
	const workers = 100
	start := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for range workers {
		wg.Go(func() {
			<-start
			if _, err := regSF.Get(ctx, domainid.SystemRealmID); err != nil {
				errCh <- err
			}
		})
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Get: %v", err)
	}
	if got := counted.listCalls.Load(); got != 1 {
		t.Fatalf("ListRealms calls = %d, want 1", got)
	}

	// 3. Realm root_scope update guard rejects missing/disjoint scopes without bumping PolicyVersion, allows widening to ancestor.
	guardSt := memory.New()
	guardReg := identity.NewRealmRegistry(guardSt)
	for _, n := range []authz.ScopeNode{
		{ID: "root", Kind: "root", Slug: "root", Name: "Root"},
		{ID: "org", ParentID: "root", Kind: "org", Slug: "org", Name: "Org"},
		{ID: "org2", ParentID: "root", Kind: "org", Slug: "org2", Name: "Org 2"},
	} {
		_ = guardSt.CreateScopeNode(ctx, n)
	}
	rm, err := guardReg.CreateRealm(ctx, domainid.RealmSpec{ID: "shop", RootScopeID: "org2", Boundary: []string{"shop:items.read"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = guardSt.CreateGroup(ctx, domainid.Group{ID: "readers", Name: "Readers", RealmID: rm.ID, ScopeID: "org2"})
	revBefore, _ := guardSt.PolicyVersion(ctx)
	for _, tc := range []struct {
		id   string
		want error
	}{{"missing", identity.ErrInvalidRealm}, {"org", domain.ErrConflict}} {
		rm.RootScopeID = tc.id
		if _, err := guardReg.UpdateRealm(ctx, rm); !errors.Is(err, tc.want) {
			t.Fatalf("root %q: got %v want %v", tc.id, err, tc.want)
		}
		if got, err := guardSt.GetRealm(ctx, rm.ID); err != nil || got.RootScopeID != "org2" {
			t.Fatalf("root after rejected update: %q err=%v", got.RootScopeID, err)
		}
		if v, _ := guardSt.PolicyVersion(ctx); v != revBefore {
			t.Fatalf("version bumped on rejected update: %d != %d", v, revBefore)
		}
	}
	rm.RootScopeID = "root"
	if _, err := guardReg.UpdateRealm(ctx, rm); err != nil {
		t.Fatalf("widen to ancestor: %v", err)
	}
}

func TestClientServiceCRUDRotationAndSPIFFEValidation(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	f.ensureSystemRealm()
	f.createRealm("alpha", "scope_alpha", []string{"alpha:items.read"}, false)
	f.createRealm("beta", "scope_beta", []string{"beta:items.read"}, false)
	clients := f.svc.Clients()

	for _, valid := range []string{"spiffe://prod.fastdash.internal/ns/orders/sa/api", "spiffe://example.org/workload"} {
		if err := identity.ValidateSPIFFEURI(valid); err != nil {
			t.Errorf("valid SPIFFE %q: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"", "https://example.org/workload", "spiffe://example.org:8080/workload", "spiffe://example.org/",
		"spiffe://example.org/a/../b", "spiffe://example.org/a?x=1", "spiffe://example.org/a#frag", "spiffe://user@example.org/a",
	} {
		if err := identity.ValidateSPIFFEURI(invalid); !errors.Is(err, identity.ErrInvalidSPIFFEURI) {
			t.Errorf("invalid SPIFFE %q: %v", invalid, err)
		}
	}

	// Confidential web + workload client + secret verification & rotation.
	cli, sec1, err := clients.CreateClient(ctx, domainid.ClientSpec{
		RealmID: domainid.SystemRealmID,
		Name:    "Billing Web", Kind: domainid.ClientKindWeb,
		RedirectURIs: []string{"https://billing.example.com/callback"}, AllowedScopes: []string{"openid", "profile", "email"},
		WorkloadSPIFFEURI: "spiffe://example.org/ns/billing/sa/web", AllowedPermissions: []string{"billing:invoices.read"},
	})
	if err != nil || sec1 == "" || cli.SecretHash == "" || cli.SecretHash == sec1 || cli.Revision != 1 {
		t.Fatalf("CreateClient: rev=%d err=%v", cli.Revision, err)
	}
	if !clients.VerifySecret(cli, sec1) || clients.VerifySecret(cli, "wrong") {
		t.Fatal("VerifySecret mismatch")
	}
	cli2, sec2, err := clients.RotateSecret(ctx, domainid.SystemRealmID, cli.ID)
	if err != nil || cli2.Revision != 2 || sec2 == sec1 || clients.VerifySecret(cli2, sec1) || !clients.VerifySecret(cli2, sec2) {
		t.Fatalf("RotateSecret: rev=%d err=%v", cli2.Revision, err)
	}

	// Public SPA enforces RequirePKCE and blocks secret rotation.
	spa, spaSec, err := clients.CreateClient(ctx, domainid.ClientSpec{
		RealmID: domainid.SystemRealmID,
		Name:    "Console SPA", Kind: domainid.ClientKindSPA, RedirectURIs: []string{"http://127.0.0.1:5173/callback"},
	})
	if err != nil || spaSec != "" || !spa.Public || !spa.RequirePKCE {
		t.Fatalf("SPA client: %+v err=%v", spa, err)
	}
	if _, _, err := clients.RotateSecret(ctx, domainid.SystemRealmID, spa.ID); !errors.Is(err, identity.ErrInvalidClient) {
		t.Fatalf("rotate SPA secret: %v", err)
	}

	// Cross-realm isolation + full CRUD (Get, List, Update, Delete).
	c1, _, err := clients.CreateClient(ctx, domainid.ClientSpec{
		RealmID: "alpha",
		ID:      "web_portal", Name: "Portal", Kind: domainid.ClientKindWeb,
		RedirectURIs: []string{"https://portal.alpha.test/cb"}, AllowedScopes: []string{"openid", "email"}, AllowedPermissions: []string{"alpha:items.read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := clients.GetClient(ctx, "alpha", c1.ID); err != nil || got.Name != "Portal" {
		t.Fatalf("GetClient: %+v err=%v", got, err)
	}
	if _, err := clients.GetClient(ctx, "beta", c1.ID); !errors.Is(err, identity.ErrClientNotFound) {
		t.Fatalf("cross-realm GetClient: %v", err)
	}
	if list, err := clients.ListClients(ctx, "alpha"); err != nil || len(list) != 1 {
		t.Fatalf("ListClients: len=%d err=%v", len(list), err)
	}
	newName, newDesc, newSPIFFE, reqPKCE, enabled := "Portal v2", "Updated", "spiffe://alpha.internal/ns/web/sa/portal", true, true
	updated, err := clients.UpdateClient(ctx, "alpha", c1.ID, identity.ClientPatch{
		Name: &newName, Description: &newDesc, Enabled: &enabled, RequirePKCE: &reqPKCE,
		RedirectURIs:  []string{"https://portal.alpha.test/cb", "https://portal.alpha.test/cb2"},
		AllowedScopes: []string{"openid", "profile", "email"}, WorkloadSPIFFEURI: &newSPIFFE,
		AllowedPermissions: []string{"alpha:items.read", "alpha:items.read"}, Metadata: map[string]string{"env": "prod"},
	})
	if err != nil || updated.Name != "Portal v2" || updated.Revision != 2 || len(updated.AllowedPermissions) != 1 {
		t.Fatalf("UpdateClient: %+v err=%v", updated, err)
	}
	if err := clients.DeleteClient(ctx, "alpha", c1.ID); err != nil {
		t.Fatal(err)
	}
	if err := clients.DeleteClient(ctx, "alpha", c1.ID); !errors.Is(err, identity.ErrClientNotFound) {
		t.Fatalf("second DeleteClient: %v", err)
	}
}

func TestIdPServiceEncryptionAADOrderingAndSecretGuard(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	f.ensureSystemRealm()
	f.createRealm("app", "scope_app", []string{"app:data.read"}, false)
	idps := f.svc.IdPs()

	gh, err := idps.UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "github", Kind: domainid.IdPKindGitHub, Enabled: true, AutoRegister: true,
		Config: identity.OAuthIdPConfig{ClientID: "gh_client_1", ClientSecret: "super-secret-gh-token"},
	})
	if err != nil || !strings.HasPrefix(gh.ConfigCipher, "enc:v1:") || strings.Contains(gh.ConfigCipher, "super-secret-gh-token") ||
		gh.PublicConfig["has_secret"] != "true" || gh.PublicConfig["client_secret"] != "" {
		t.Fatalf("UpsertOAuthProvider: %+v err=%v", gh, err)
	}
	tampered := gh.Clone()
	tampered.RealmID = domainid.SystemRealmID
	if _, err := idps.DecryptOAuthConfig(tampered); err == nil {
		t.Fatal("expected AAD mismatch across realms")
	}

	// Secret preserved on display update; rejected when endpoint changes without explicit secret.
	ghUpd, err := idps.UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "github", Name: "GitHub Enterprise", Kind: domainid.IdPKindGitHub, Enabled: true,
		Config: identity.OAuthIdPConfig{ClientID: "gh_client_1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := idps.DecryptOAuthConfig(ghUpd); err != nil || dec.ClientSecret != "super-secret-gh-token" {
		t.Fatalf("preserved secret lost: %+v err=%v", dec, err)
	}
	if _, err := idps.UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "github", Kind: domainid.IdPKindGitHub, Enabled: true,
		Config: identity.OAuthIdPConfig{ClientID: "gh_client_1", TokenURL: "https://attacker.example.com/steal"},
	}); !errors.Is(err, identity.ErrInvalidIdP) {
		t.Fatalf("endpoint change without secret: %v", err)
	}

	// Ordering of ListEnabledOAuth (popularity order: google -> github -> discord -> aws_cognito) + parameterized secret guard + TestLDAPConfig guard.
	_, _ = idps.UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "google", Kind: domainid.IdPKindGoogle, Enabled: true,
		Config: identity.OAuthIdPConfig{ClientID: "gg", ClientSecret: "sec", Scopes: []string{"openid", "email", "openid"}, AllowedDomains: []string{"App.Test", "app.test"}},
	})
	_, _ = idps.UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "disabled-ms", Kind: domainid.IdPKindMicrosoft, Enabled: false, Config: identity.OAuthIdPConfig{ClientID: "ms"},
	})
	if enabled, err := idps.ListEnabledOAuth(ctx, "app"); err != nil || len(enabled) != 2 || enabled[0].ID != "google" || enabled[1].ID != "github" {
		t.Fatalf("ListEnabledOAuth: %+v err=%v", enabled, err)
	}
	if _, err := idps.UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "cognito", Kind: domainid.IdPKindAWSCognito, Enabled: true,
		Config: identity.OAuthIdPConfig{ClientID: "cog_cid", ClientSecret: "cog_secret", Domain: "https://demo.auth.us-east-1.amazoncognito.com"},
	}); err != nil {
		t.Fatalf("UpsertOAuthProvider aws_cognito: %v", err)
	}
	// Changing derived-endpoint domain without explicit client_secret must be rejected.
	if _, err := idps.UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "cognito", Kind: domainid.IdPKindAWSCognito, Enabled: true,
		Config: identity.OAuthIdPConfig{ClientID: "cog_cid", Domain: "https://evil.auth.us-east-1.amazoncognito.com"},
	}); !errors.Is(err, identity.ErrInvalidIdP) {
		t.Fatalf("aws_cognito domain change without secret: %v", err)
	}
	if cat := idps.OAuthProviderCatalog(); len(cat) != 54 || cat[0].Kind != "google" || cat[1].Kind != "github" {
		t.Fatalf("OAuthProviderCatalog: len=%d first=%v", len(cat), cat[:2])
	}
	if err := idps.Delete(ctx, "app", "cognito"); err != nil {
		t.Fatalf("delete cognito: %v", err)
	}
	if err := idps.TestLDAPConfig(ctx, ldap.Config{Host: "remote.invalid"}); err == nil {
		t.Fatal("expected plain remote LDAP TestLDAPConfig error")
	}

	// LDAP secret encryption, host-change guard, List & Delete.
	ldapRec, err := idps.UpsertLDAPProvider(ctx, "app", identity.LDAPIdPInput{
		ID: "corp-ldap", Enabled: true,
		Config: ldap.Config{Host: "ldap.corp.example", Port: 636, UseTLS: true, BaseDN: "dc=corp,dc=example", BindDN: "cn=svc,dc=corp,dc=example", BindPassword: "ldap-bind-secret"},
	})
	if err != nil || strings.Contains(ldapRec.ConfigCipher, "ldap-bind-secret") {
		t.Fatalf("UpsertLDAPProvider: err=%v", err)
	}
	if _, err := idps.UpsertLDAPProvider(ctx, "app", identity.LDAPIdPInput{
		ID: "corp-ldap", Enabled: true,
		Config: ldap.Config{Host: "evil.corp.example", Port: 636, UseTLS: true, BaseDN: "dc=corp,dc=example", BindDN: "cn=svc,dc=corp,dc=example"},
	}); !errors.Is(err, identity.ErrInvalidIdP) {
		t.Fatalf("LDAP host change without secret: %v", err)
	}
	if list, err := idps.List(ctx, "app"); err != nil || len(list) != 4 {
		t.Fatalf("List idps: len=%d err=%v", len(list), err)
	}
	if err := idps.Delete(ctx, "app", "corp-ldap"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.GetIdentityProvider(ctx, "app", "corp-ldap"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleted IdP still found: %v", err)
	}
}

type testSiteKey struct{}
type testSiteBinding struct {
	tenantID, siteID, realmID string
	realmScoped               bool
}
type testBindingResolver struct{}

func (testBindingResolver) BindingKey(ctx context.Context) string {
	sb, ok := ctx.Value(testSiteKey{}).(testSiteBinding)
	if !ok {
		return "platform"
	}
	if sb.realmScoped {
		return "tenant:" + sb.tenantID + "/realm:" + sb.realmID
	}
	return "site:" + sb.siteID
}

func (testBindingResolver) CookieName(ctx context.Context, rm domainid.Realm, https bool) string {
	base := "iam_" + rm.ID + "_session"
	if sb, ok := ctx.Value(testSiteKey{}).(testSiteBinding); ok && !sb.realmScoped && sb.siteID != "" {
		base = "iam_" + rm.ID + "_" + sb.siteID + "_session"
	}
	if https {
		return "__Host-" + base
	}
	return "_" + base
}

func TestSessionCookieUsesHostPrefixAndSiteBinding(t *testing.T) {
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) {
		cfg.SessionBinding = testBindingResolver{}
	})
	ctx := f.ctx
	f.bootstrapOwner("admin@example.test", "AdminPass-2026!", "Owner")

	login := func(c context.Context) (token, bindingKey string, cookie *http.Cookie) {
		t.Helper()
		res, err := f.svc.Login(c, domainid.LoginInput{
			RealmID: domainid.SystemRealmID, Identifier: "admin@example.test", Password: "AdminPass-2026!", IP: "127.0.0.1", HTTPS: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.Token, res.Session.BindingKey, res.Cookie
	}

	// 1. Platform HTTPS login -> __Host-iam_system_session + binding_key="platform".
	_, platBind, platCookie := login(ctx)
	if platBind != "platform" || platCookie == nil ||
		platCookie.Name != "__Host-iam_system_session" || platCookie.Path != "/" || platCookie.Domain != "" || !platCookie.Secure || !platCookie.HttpOnly {
		t.Fatalf("platform login: binding=%q cookie=%+v", platBind, platCookie)
	}

	// 2. Site-scoped HTTPS login -> site:<id> binding; rejected on Site B and Platform.
	siteACtx := context.WithValue(ctx, testSiteKey{}, testSiteBinding{tenantID: "acme", siteID: "site_a", realmID: domainid.SystemRealmID})
	siteBCtx := context.WithValue(ctx, testSiteKey{}, testSiteBinding{tenantID: "acme", siteID: "site_b", realmID: domainid.SystemRealmID})
	siteATok, siteABind, siteACookie := login(siteACtx)
	if siteABind != "site:site_a" || siteACookie == nil ||
		siteACookie.Name != "__Host-iam_system_site_a_session" || siteACookie.Path != "/" || siteACookie.Domain != "" || !siteACookie.Secure {
		t.Fatalf("site A login: binding=%q cookie=%+v", siteABind, siteACookie)
	}
	if _, _, err := f.svc.AuthenticateSession(siteACtx, domainid.SystemRealmID, siteATok); err != nil {
		t.Fatalf("site A auth: %v", err)
	}
	for _, tc := range []struct {
		name string
		c    context.Context
	}{{"site_b", siteBCtx}, {"platform", ctx}} {
		if _, _, err := f.svc.AuthenticateSession(tc.c, domainid.SystemRealmID, siteATok); !errors.Is(err, identity.ErrSessionBindingMismatch) {
			t.Fatalf("%s binding mismatch: %v", tc.name, err)
		}
	}

	// 3. Realm-scoped sites share tenant:acme/realm:system binding & cookie.
	realmACtx := context.WithValue(ctx, testSiteKey{}, testSiteBinding{tenantID: "acme", siteID: "site_a", realmID: domainid.SystemRealmID, realmScoped: true})
	realmBCtx := context.WithValue(ctx, testSiteKey{}, testSiteBinding{tenantID: "acme", siteID: "site_b", realmID: domainid.SystemRealmID, realmScoped: true})
	sharedTok, sharedBind, sharedCookie := login(realmACtx)
	if sharedBind != "tenant:acme/realm:system" || sharedCookie.Name != "__Host-iam_system_session" {
		t.Fatalf("realm-scoped login: binding=%q cookie=%q", sharedBind, sharedCookie.Name)
	}
	if _, _, err := f.svc.AuthenticateSession(realmBCtx, domainid.SystemRealmID, sharedTok); err != nil {
		t.Fatalf("realm-scoped shared on site B: %v", err)
	}

	// 4. AuthenticateAllowedRealms accepts site HTTPS cookie.
	reqOK := httptest.NewRequest(http.MethodGet, "https://acme.example.test/_/api/meta", nil)
	reqOK = reqOK.WithContext(domain.WithRequestMeta(siteACtx, domain.RequestMeta{HTTPS: true, Authority: "acme.example.test"}))
	reqOK.AddCookie(siteACookie)
	if p, hasCred, err := f.svc.AuthenticateAllowedRealms(reqOK, domainid.NewRealmSet(domainid.SystemRealmID)); err != nil || !hasCred || p.AccountID == "" || !strings.HasPrefix(siteACookie.Name, "__Host-") {
		t.Fatalf("AuthenticateAllowedRealms: (%+v, %v, %v)", p, hasCred, err)
	}
	// R3: HTTPS request carrying only unprefixed plain cookie must NOT authenticate.
	reqPlain := httptest.NewRequest(http.MethodGet, "https://acme.example.test/_/api/meta", nil)
	reqPlain = reqPlain.WithContext(domain.WithRequestMeta(siteACtx, domain.RequestMeta{HTTPS: true, Authority: "acme.example.test"}))
	reqPlain.AddCookie(&http.Cookie{Name: "_iam_system_site_a_session", Value: siteATok})
	if p, hasCred, err := f.svc.AuthenticateAllowedRealms(reqPlain, domainid.NewRealmSet(domainid.SystemRealmID)); hasCred || err != nil || p.AccountID != "" {
		t.Fatalf("R3 HTTPS fallback must never accept plain cookie: (%+v, %v, %v)", p, hasCred, err)
	}
}
