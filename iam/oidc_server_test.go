package iam_test

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/authkit/oauth2"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
)

func TestOIDCServerAuthCodePKCEConsentRevokeAndGuards(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	owner := f.bootstrapOwner("admin@fastdash.local", "AdminPass-2026!", "System Admin")
	loginRes, _ := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "AdminPass-2026!"})
	principal, _, _ := f.svc.AuthenticateSession(ctx, domainid.SystemRealmID, loginRes.Token)

	oidc := identity.NewOIDCServer(f.svc)
	doc := oidc.DiscoveryDocument("https://iam.example.com", domainid.SystemRealmID)
	if doc.Issuer != "https://iam.example.com/api/v1/realms/system" ||
		doc.AuthorizationEndpoint != "https://iam.example.com/api/v1/realms/system/auth/oauth2/authorize" ||
		doc.TokenEndpoint != "https://iam.example.com/api/v1/realms/system/auth/oauth2/token" ||
		doc.UserInfoEndpoint != "https://iam.example.com/api/v1/realms/system/auth/oauth2/userinfo" ||
		doc.RevocationEndpoint != "https://iam.example.com/api/v1/realms/system/auth/oauth2/revoke" {
		t.Fatalf("DiscoveryDocument: %+v", doc)
	}

	// The metadata is a host authorization-server template, not an OP
	// configuration. Retain the host paths and advertise only supported grants
	// and built-in account-information scopes.
	metadata, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(metadata, &fields); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"response_types_supported":              `["code"]`,
		"grant_types_supported":                 `["authorization_code"]`,
		"code_challenge_methods_supported":      `["S256"]`,
		"token_endpoint_auth_methods_supported": `["client_secret_post","client_secret_basic","none"]`,
		"scopes_supported":                      `["profile","email"]`,
	} {
		if got := string(fields[key]); got != want {
			t.Errorf("metadata %s = %s, want %s", key, got, want)
		}
	}
	for _, key := range []string{"subject_types_supported", "id_token_signing_alg_values_supported", "jwks_uri"} {
		if _, ok := fields[key]; ok {
			t.Errorf("OAuth metadata must not advertise unsupported OP capability %q", key)
		}
	}

	// Confidential client requiring PKCE + error guards.
	cli, secret, err := f.svc.Clients().CreateClient(ctx, domainid.ClientSpec{
		RealmID: domainid.SystemRealmID,
		Name:    "Portal Web", Kind: domainid.ClientKindWeb, RequirePKCE: true,
		RedirectURIs: []string{"https://portal.example.com/cb"}, AllowedScopes: []string{"openid", "profile", "email"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pkce, _ := oauth2.GeneratePKCE()
	if _, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{GrantType: "client_credentials"}); !errors.Is(err, identity.ErrUnsupportedGrantType) {
		t.Fatalf("unsupported grant: %v", err)
	}
	if _, err := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, principal, identity.AuthorizeRequest{ClientID: cli.ID, RedirectURI: "https://evil.example.com/cb"}); !errors.Is(err, identity.ErrInvalidRedirectURI) {
		t.Fatalf("invalid redirect: %v", err)
	}
	if _, err := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, principal, identity.AuthorizeRequest{ClientID: cli.ID, RedirectURI: "https://portal.example.com/cb", Scope: "openid email", State: "st1"}); !errors.Is(err, identity.ErrPKCERequired) {
		t.Fatalf("missing PKCE: %v", err)
	}
	if _, err := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, principal, identity.AuthorizeRequest{
		ClientID: cli.ID, RedirectURI: "https://portal.example.com/cb", Scope: "openid admin_all", CodeChallenge: pkce.Challenge, CodeChallengeMethod: "S256",
	}); !errors.Is(err, identity.ErrInvalidScope) {
		t.Fatalf("invalid scope: %v", err)
	}

	issueCode := func(clientID, redirURI, scope string) string {
		t.Helper()
		c, err := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, principal, identity.AuthorizeRequest{
			ClientID: clientID, RedirectURI: redirURI, Scope: scope, State: "st1", CodeChallenge: pkce.Challenge, CodeChallengeMethod: "S256",
		})
		if err != nil {
			t.Fatal(err)
		}
		r, err := oidc.CompleteAuthorization(ctx, domainid.SystemRealmID, principal, c.ConsentToken, true)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(r)
		if u.Query().Get("state") != "st1" {
			t.Fatalf("redirect missing state: %s", r)
		}
		return u.Query().Get("code")
	}

	// Wrong verifier fails; wrong secret fails before code consumption; valid exchange succeeds; replay fails.
	badVerCode := issueCode(cli.ID, "https://portal.example.com/cb", "openid")
	if _, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", Code: badVerCode, RedirectURI: "https://portal.example.com/cb",
		ClientID: cli.ID, ClientSecret: secret, CodeVerifier: "wrong-verifier-00000000000000000000000000000000",
	}); !errors.Is(err, identity.ErrInvalidCodeVerifier) {
		t.Fatalf("wrong verifier: %v", err)
	}
	authCode := issueCode(cli.ID, "https://portal.example.com/cb", "openid email")
	if _, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", Code: authCode, RedirectURI: "https://portal.example.com/cb",
		ClientID: cli.ID, ClientSecret: "wrong-secret", CodeVerifier: pkce.Verifier,
	}); !errors.Is(err, identity.ErrInvalidClientSecret) {
		t.Fatalf("wrong secret: %v", err)
	}
	tokRes, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", Code: authCode, RedirectURI: "https://portal.example.com/cb",
		ClientID: cli.ID, ClientSecret: secret, CodeVerifier: pkce.Verifier,
	})
	if err != nil || tokRes.AccessToken == "" {
		t.Fatalf("ExchangeCode failed: %v", err)
	}
	// Retain existing client scopes without promising a local OIDC ID token.
	// The actual exchange is an OAuth access-token response, and the internal
	// account key is not serialized into it.
	exchange, err := json.Marshal(tokRes)
	if err != nil {
		t.Fatal(err)
	}
	var tokenFields map[string]json.RawMessage
	if err := json.Unmarshal(exchange, &tokenFields); err != nil {
		t.Fatal(err)
	}
	if len(tokenFields) != 4 || string(tokenFields["token_type"]) != `"Bearer"` ||
		string(tokenFields["scope"]) != `"openid email"` ||
		string(tokenFields["expires_in"]) != "900" || len(tokenFields["access_token"]) == 0 {
		t.Fatal("unexpected OAuth access-token response contract")
	}
	if _, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", Code: authCode, RedirectURI: "https://portal.example.com/cb",
		ClientID: cli.ID, ClientSecret: secret, CodeVerifier: pkce.Verifier,
	}); !errors.Is(err, identity.ErrInvalidGrant) {
		t.Fatalf("code replay: %v", err)
	}
	if ui, err := oidc.UserInfo(ctx, domainid.SystemRealmID, tokRes.AccessToken); err != nil || ui.Subject != owner.ID || ui.Email != owner.Email || ui.Name != "" {
		t.Fatalf("UserInfo email-only: %+v err=%v", ui, err)
	}
	// Rotating client secret bumps revision and invalidates access token.
	if _, _, err := f.svc.Clients().RotateSecret(ctx, domainid.SystemRealmID, cli.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.UserInfo(ctx, domainid.SystemRealmID, tokRes.AccessToken); !errors.Is(err, identity.ErrInvalidAccessToken) {
		t.Fatalf("post-rotation UserInfo: %v", err)
	}

	// Public SPA consent denial, full profile+email UserInfo, RevokeAccessToken, and RFC 7009 silent revoke.
	spa, _, _ := f.svc.Clients().CreateClient(ctx, domainid.ClientSpec{
		RealmID: domainid.SystemRealmID,
		Name:    "My SPA", Kind: domainid.ClientKindSPA,
		RedirectURIs: []string{"http://127.0.0.1:3000/cb"}, AllowedScopes: []string{"openid", "profile", "email"},
	})
	cDeny, _ := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, principal, identity.AuthorizeRequest{
		ClientID: spa.ID, RedirectURI: "http://127.0.0.1:3000/cb", State: "deny", CodeChallenge: pkce.Challenge, CodeChallengeMethod: "S256",
	})
	if denyRedir, err := oidc.CompleteAuthorization(ctx, domainid.SystemRealmID, principal, cDeny.ConsentToken, false); err != nil || !strings.Contains(denyRedir, "error=access_denied") {
		t.Fatalf("consent deny: %q err=%v", denyRedir, err)
	}
	spaCode := issueCode(spa.ID, "http://127.0.0.1:3000/cb", "openid profile email")
	spaTok, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", Code: spaCode, RedirectURI: "http://127.0.0.1:3000/cb", ClientID: spa.ID, CodeVerifier: pkce.Verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ui, err := oidc.UserInfo(ctx, domainid.SystemRealmID, spaTok.AccessToken); err != nil || ui.Name != "System Admin" || ui.Email != owner.Email {
		t.Fatalf("SPA UserInfo: %+v err=%v", ui, err)
	}
	if err := oidc.RevokeAccessToken(ctx, domainid.SystemRealmID, spaTok.AccessToken); err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.UserInfo(ctx, domainid.SystemRealmID, spaTok.AccessToken); !errors.Is(err, identity.ErrInvalidAccessToken) {
		t.Fatalf("revoked SPA token: %v", err)
	}
	if err := oidc.RevokeAccessToken(ctx, domainid.SystemRealmID, "not-a-valid-token"); err != nil {
		t.Fatalf("RFC 7009 silent revoke: %v", err)
	}
}

func TestOIDCServerChecksLiveSessionAndExchangeAccount(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	owner := f.bootstrapOwner("oidc@example.test", "StrongPass-2026!", "Owner")
	res, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "StrongPass-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := f.svc.AuthenticateSession(ctx, domainid.SystemRealmID, res.Token)
	if err != nil {
		t.Fatal(err)
	}
	cl, secret, err := f.svc.Clients().CreateClient(ctx, domainid.ClientSpec{
		RealmID: domainid.SystemRealmID, Name: "Web", Kind: domainid.ClientKindWeb,
		RedirectURIs: []string{"https://app.example.test/cb"}, AllowedScopes: []string{"profile"},
	})
	if err != nil {
		t.Fatal(err)
	}
	oidc := identity.NewOIDCServer(f.svc)
	chal, err := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, p, identity.AuthorizeRequest{
		ClientID: cl.ID, RedirectURI: "https://app.example.test/cb", Scope: "profile",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Revoke session before CompleteAuthorization -> rejected.
	if err := f.svc.RevokeSession(ctx, p.RealmID, p.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.CompleteAuthorization(ctx, domainid.SystemRealmID, p, chal.ConsentToken, true); !errors.Is(err, identity.ErrSessionExpired) {
		t.Fatalf("revoked session CompleteAuthorization = %v, want ErrSessionExpired", err)
	}
	// Issue valid auth code then disable account before ExchangeCode -> denied.
	res2, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "StrongPass-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	p2, _, _ := f.svc.AuthenticateSession(ctx, domainid.SystemRealmID, res2.Token)
	chal2, err := oidc.BeginAuthorization(ctx, domainid.SystemRealmID, p2, identity.AuthorizeRequest{
		ClientID: cl.ID, RedirectURI: "https://app.example.test/cb", Scope: "profile",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatal(err)
	}
	redir, err := oidc.CompleteAuthorization(ctx, domainid.SystemRealmID, p2, chal2.ConsentToken, true)
	if err != nil {
		t.Fatal(err)
	}
	acc, _ := f.st.GetAccount(ctx, domainid.SystemRealmID, owner.ID)
	acc.AdminState = domainid.AccountAdminDisabled
	_ = f.st.UpdateAccount(ctx, acc)
	u, err := url.Parse(redir)
	if err != nil {
		t.Fatal(err)
	}
	code := u.Query().Get("code")
	if _, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", ClientID: cl.ID, ClientSecret: secret,
		Code: code, RedirectURI: "https://app.example.test/cb",
		CodeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
	}); !errors.Is(err, identity.ErrAccountInactive) {
		t.Fatalf("disabled account ExchangeCode = %v, want ErrAccountInactive", err)
	}
	// Auth code must be consumed even on denial.
	acc.AdminState = domainid.AccountAdminEnabled
	_ = f.st.UpdateAccount(ctx, acc)
	if _, err := oidc.ExchangeCode(ctx, domainid.SystemRealmID, identity.TokenExchangeRequest{
		GrantType: "authorization_code", ClientID: cl.ID, ClientSecret: secret,
		Code: code, RedirectURI: "https://app.example.test/cb",
		CodeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
	}); !errors.Is(err, identity.ErrInvalidGrant) {
		t.Fatalf("replayed denied auth code = %v, want ErrInvalidGrant", err)
	}
}

func TestClientCredentialsScopeValidationAndRootGuard(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	rm := f.createRealm("m2m_rm", "sc_m2m", []string{"app:*"}, false)
	pol := rm.AuthPolicy
	pol.ClientCredentialsEnabled = true
	rm.AuthPolicy = pol
	_, err := f.svc.Realms().UpdateRealm(ctx, rm)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.st.CreateScopeNode(ctx, authz.ScopeNode{ID: "sc_other", ParentID: authz.RootScopeID, Path: "/root/sc_other", Depth: 1, Kind: "org", Slug: "other", Name: "Other"})
	_ = f.st.CreateScopeNode(ctx, authz.ScopeNode{ID: "sc_child", ParentID: "sc_m2m", Path: "/root/sc_m2m/sc_child", Depth: 2, Kind: "project", Slug: "child", Name: "Child"})
	svcAcc := domainid.Account{
		ID: "svc_m2m", RealmID: rm.ID, Email: "svc@m2m.test", DisplayName: "Svc",
		Kind: domainid.AccountKindService, AdminState: domainid.AccountAdminEnabled,
		CreatedAt: f.now, UpdatedAt: f.now,
	}
	if err := f.st.CreateAccount(ctx, svcAcc); err != nil {
		t.Fatal(err)
	}
	// Out-of-realm ScopeID must be rejected.
	if _, _, err := f.svc.Clients().CreateClient(ctx, domainid.ClientSpec{
		RealmID: rm.ID, Name: "BadM2M", Kind: domainid.ClientKindService,
		ClientCredentials: &domainid.ClientCredentialsGrant{
			Audience: "https://api.m2m.test", ServiceAccountID: svcAcc.ID, ScopeID: "sc_other", Permissions: []string{"app:read"},
		},
	}); err == nil {
		t.Fatal("expected out-of-realm ClientCredentials.ScopeID rejection")
	}
	// Valid child scope succeeds, and moving realm root to a sibling must be blocked by guardRealmRootChange.
	if _, _, err := f.svc.Clients().CreateClient(ctx, domainid.ClientSpec{
		RealmID: rm.ID, Name: "GoodM2M", Kind: domainid.ClientKindService,
		ClientCredentials: &domainid.ClientCredentialsGrant{
			Audience: "https://api.m2m.test", ServiceAccountID: svcAcc.ID, ScopeID: "sc_child", Permissions: []string{"app:read"},
		},
	}); err != nil {
		t.Fatalf("valid ClientCredentials.ScopeID failed: %v", err)
	}
	rm2, _ := f.st.GetRealm(ctx, rm.ID)
	rm2.RootScopeID = "sc_other"
	if _, err := f.svc.Realms().UpdateRealm(ctx, rm2); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict moving realm root past active machine client scope, got %v", err)
	}
}
