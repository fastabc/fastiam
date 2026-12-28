package iam_test

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/authkit/oauth2"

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
