package iam_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/fastabc/fastiam/authkit/oauth2"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/domain"
)

func TestAuthenticatedOAuthLinkAndUnlinkFlows(t *testing.T) {
	ctx := context.Background()
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) {
		cfg.AllowLoopbackOAuth = true
	})
	f.ensureSystemRealm()
	f.createRealm("app", "scope_app", []string{"app:items.read"}, true)

	// Synthetic local OAuth/OIDC test server (no external network).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gh/token":
			_ = r.ParseForm()
			switch r.FormValue("code") {
			case "gh_code_alice":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gh_tok_alice"})
			case "gh_code_alice_2":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gh_tok_alice_2"})
			case "gh_code_bob":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gh_tok_bob"})
			default:
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			}
		case "/gh/user":
			switch r.Header.Get("Authorization") {
			case "Bearer gh_tok_alice":
				// Intentionally different email from local account email.
				_ = json.NewEncoder(w).Encode(map[string]any{"id": 1001, "login": "alice-gh", "name": "Alice GH"})
			case "Bearer gh_tok_alice_2":
				_ = json.NewEncoder(w).Encode(map[string]any{"id": 1002, "login": "alice-gh-alt", "name": "Alice Alt"})
			case "Bearer gh_tok_bob":
				_ = json.NewEncoder(w).Encode(map[string]any{"id": 2001, "login": "bob-gh", "name": "Bob GH"})
			default:
				http.Error(w, "unauth", http.StatusUnauthorized)
			}
		case "/gh/emails":
			switch r.Header.Get("Authorization") {
			case "Bearer gh_tok_alice":
				_ = json.NewEncoder(w).Encode([]map[string]any{{"email": "different-gh@personal.test", "primary": true, "verified": true}})
			case "Bearer gh_tok_alice_2":
				_ = json.NewEncoder(w).Encode([]map[string]any{{"email": "alt-gh@personal.test", "primary": true, "verified": true}})
			case "Bearer gh_tok_bob":
				_ = json.NewEncoder(w).Encode([]map[string]any{{"email": "bob-gh@personal.test", "primary": true, "verified": true}})
			default:
				_ = json.NewEncoder(w).Encode([]map[string]any{})
			}
		case "/wx/token":
			switch r.URL.Query().Get("code") {
			case "wx_code_alice":
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "wx_tok_alice", "openid": "wx_open_1", "unionid": "wx_union_1"})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"errcode": 40029, "errmsg": "invalid code"})
			}
		case "/wx/userinfo":
			// WeChat returns no email at all.
			_ = json.NewEncoder(w).Encode(map[string]any{"openid": "wx_open_1", "unionid": "wx_union_1", "nickname": "Alice WeChat"})
		case "/corp/token":
			_ = r.ParseForm()
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "corp_" + r.FormValue("code")})
		case "/corp/userinfo":
			switch r.Header.Get("Authorization") {
			case "Bearer corp_denied":
				_ = json.NewEncoder(w).Encode(map[string]any{"sub": "corp_sub_denied", "email": "alice@outside.test", "email_verified": true})
			case "Bearer corp_ok":
				_ = json.NewEncoder(w).Encode(map[string]any{"sub": "corp_sub_ok", "email": "alice@corp.test", "email_verified": true})
			default:
				http.Error(w, "unauth", http.StatusUnauthorized)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Configure GitHub, WeChat, and domain-restricted OIDC providers.
	if _, err := f.svc.IdPs().UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "github", Name: "GitHub", Kind: domainid.IdPKindGitHub, Enabled: true, AutoRegister: true,
		Config: identity.OAuthIdPConfig{
			ClientID: "gh_cid", ClientSecret: "gh_sec",
			AuthURL: srv.URL + "/gh/auth", TokenURL: srv.URL + "/gh/token",
			UserInfoURL: srv.URL + "/gh/user", GitHubEmailsURL: srv.URL + "/gh/emails",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.IdPs().UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "wechat", Name: "WeChat", Kind: domainid.IdPKindWeChat, Enabled: true, AutoRegister: false,
		Config: identity.OAuthIdPConfig{
			ClientID: "wx_cid", ClientSecret: "wx_sec",
			AuthURL: srv.URL + "/wx/auth", TokenURL: srv.URL + "/wx/token",
			UserInfoURL: srv.URL + "/wx/userinfo",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.IdPs().UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "corp-oidc", Name: "Corp OIDC", Kind: domainid.IdPKindOIDC, Enabled: true, AutoRegister: false,
		Config: identity.OAuthIdPConfig{
			ClientID: "corp_cid", ClientSecret: "corp_sec", Issuer: "https://corp.test",
			AuthURL: srv.URL + "/corp/auth", TokenURL: srv.URL + "/corp/token", UserInfoURL: srv.URL + "/corp/userinfo",
			AllowedDomains: []string{"corp.test"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Disabled provider should not appear in enabled providers list.
	if _, err := f.svc.IdPs().UpsertOAuthProvider(ctx, "app", identity.OAuthIdPInput{
		ID: "google", Name: "Google", Kind: domainid.IdPKindGoogle, Enabled: false,
		Config: identity.OAuthIdPConfig{ClientID: "gg_cid"},
	}); err != nil {
		t.Fatal(err)
	}

	// Register two local password users: Alice and Bob.
	aliceRes, err := f.svc.SelfRegister(ctx, "app", identity.SelfRegisterInput{
		Email: "alice@local.test", DisplayName: "Alice", Password: "AlicePassword-2026!",
	}, domain.RequestMeta{})
	if err != nil {
		t.Fatal(err)
	}
	alicePrincipal, _, err := f.svc.AuthenticateSession(ctx, "app", aliceRes.Token)
	if err != nil {
		t.Fatal(err)
	}
	bobRes, err := f.svc.SelfRegister(ctx, "app", identity.SelfRegisterInput{
		Email: "bob@local.test", DisplayName: "Bob", Password: "BobPassword-2026!",
	}, domain.RequestMeta{})
	if err != nil {
		t.Fatal(err)
	}
	bobPrincipal, _, err := f.svc.AuthenticateSession(ctx, "app", bobRes.Token)
	if err != nil {
		t.Fatal(err)
	}

	// 1. PAT / non-session principal cannot list or start OAuth linking.
	_, _, err = f.svc.IssuePAT(ctx, domainid.TokenSpec{RealmID: "app", AccountID: alicePrincipal.AccountID, Name: "pat"})
	if err != nil {
		t.Fatal(err)
	}
	patPrincipal := alicePrincipal
	patPrincipal.CredentialKind = domainid.AuthenticatedPAT
	if _, err := f.svc.ListOAuthLinks(ctx, patPrincipal); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("PAT ListOAuthLinks = %v, want ErrForbidden", err)
	}
	if _, _, err := f.svc.StartOAuthLink(ctx, patPrincipal, "github", "http://127.0.0.1:8080/cb"); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("PAT StartOAuthLink = %v, want ErrForbidden", err)
	}

	// 2. ListOAuthLinks shows only enabled OAuth providers in canonical order, with no bindings initially.
	links, err := f.svc.ListOAuthLinks(ctx, alicePrincipal)
	if err != nil {
		t.Fatal(err)
	}
	if len(links.Providers) != 3 || links.Providers[0].ID != "github" || links.Providers[1].ID != "wechat" || links.Providers[2].ID != "corp-oidc" {
		t.Fatalf("unexpected enabled providers: %+v", links.Providers)
	}
	if len(links.Identities) != 0 {
		t.Fatalf("expected 0 linked identities initially, got %+v", links.Identities)
	}

	// 3. Alice links GitHub even though GitHub email differs from her local account email.
	authURL, state, err := f.svc.StartOAuthLink(ctx, alicePrincipal, "github", "http://127.0.0.1:8080/auth/oauth/links/github/callback")
	if err != nil {
		t.Fatalf("StartOAuthLink github: %v", err)
	}
	if !identity.IsOAuthLinkState(state) {
		t.Fatalf("expected IsOAuthLinkState(%q) == true", state)
	}
	if parsed, err := url.Parse(authURL); err != nil || parsed.Query().Get("state") != state {
		t.Fatalf("unexpected authURL %q", authURL)
	}
	// Link state cannot be redeemed via login HandleOAuthCallback.
	if _, err := f.svc.HandleOAuthCallback(ctx, "app", "github", "gh_code_alice", state, ""); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("login callback must reject link state: %v", err)
	}
	ticket, err := f.svc.HandleOAuthLinkCallback(ctx, "app", "github", "gh_code_alice", state, "")
	if err != nil {
		t.Fatalf("HandleOAuthLinkCallback: %v", err)
	}
	// Replay of state fails.
	if _, err := f.svc.HandleOAuthLinkCallback(ctx, "app", "github", "gh_code_alice", state, ""); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("replayed link state = %v, want ErrOAuthInvalidState", err)
	}
	// Link ticket cannot be redeemed via login ExchangeOAuthCode.
	if _, _, err := f.svc.ExchangeOAuthCode(ctx, "app", ticket, "127.0.0.1", "ua", true); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("ExchangeOAuthCode must reject link ticket: %v", err)
	}
	// Another user's session (Bob) cannot redeem Alice's link ticket.
	if _, err := f.svc.CompleteOAuthLink(ctx, bobPrincipal, ticket); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("wrong session CompleteOAuthLink = %v, want ErrOAuthInvalidState", err)
	}

	// Re-run link for Alice and complete from Alice's session.
	_, state2, err := f.svc.StartOAuthLink(ctx, alicePrincipal, "github", "http://127.0.0.1:8080/auth/oauth/links/github/callback")
	if err != nil {
		t.Fatal(err)
	}
	ticket2, err := f.svc.HandleOAuthLinkCallback(ctx, "app", "github", "gh_code_alice", state2, "")
	if err != nil {
		t.Fatal(err)
	}
	linkedGH, err := f.svc.CompleteOAuthLink(ctx, alicePrincipal, ticket2)
	if err != nil {
		t.Fatalf("CompleteOAuthLink github: %v", err)
	}
	if linkedGH.ProviderID != "github" || linkedGH.Subject != "1001" || linkedGH.Email != "different-gh@personal.test" || !linkedGH.CanUnlink {
		t.Fatalf("unexpected linked GitHub identity: %+v", linkedGH)
	}
	// Ticket replay must fail.
	if _, err := f.svc.CompleteOAuthLink(ctx, alicePrincipal, ticket2); !errors.Is(err, identity.ErrOAuthInvalidState) {
		t.Fatalf("replayed ticket = %v, want ErrOAuthInvalidState", err)
	}

	// 4. Alice can now sign in via OAuth login using the bound GitHub account!
	_, loginState, err := f.svc.StartOAuth(ctx, "app", "github", "http://127.0.0.1:8080/auth/oauth/github/callback")
	if err != nil {
		t.Fatal(err)
	}
	if identity.IsOAuthLinkState(loginState) {
		t.Fatalf("login state must not match IsOAuthLinkState")
	}
	exchCode, err := f.svc.HandleOAuthCallback(ctx, "app", "github", "gh_code_alice", loginState, "")
	if err != nil {
		t.Fatalf("OAuth login after link failed: %v", err)
	}
	oauthSess, _, err := f.svc.ExchangeOAuthCode(ctx, "app", exchCode, "127.0.0.1", "ua", true)
	if err != nil || oauthSess.Account.ID != alicePrincipal.AccountID {
		t.Fatalf("OAuth login account mismatch: %+v err=%v", oauthSess.Account, err)
	}

	// 5. Same account cannot bind a second identity on the same provider.
	if _, _, err := f.svc.StartOAuthLink(ctx, alicePrincipal, "github", "http://127.0.0.1:8080/cb"); !errors.Is(err, identity.ErrOAuthProviderAlreadyLinked) {
		t.Fatalf("duplicate provider StartOAuthLink = %v, want ErrOAuthProviderAlreadyLinked", err)
	}

	// 6. Bob cannot hijack Alice's already-linked GitHub subject.
	_, bobState, err := f.svc.StartOAuthLink(ctx, bobPrincipal, "github", "http://127.0.0.1:8080/cb")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.HandleOAuthLinkCallback(ctx, "app", "github", "gh_code_alice", bobState, ""); !errors.Is(err, identity.ErrOAuthIdentityAlreadyLinked) {
		t.Fatalf("hijack attempt = %v, want ErrOAuthIdentityAlreadyLinked", err)
	}

	// 7. Alice links WeChat (no email returned by provider!).
	_, wxState, err := f.svc.StartOAuthLink(ctx, alicePrincipal, "wechat", "http://127.0.0.1:8080/cb")
	if err != nil {
		t.Fatalf("StartOAuthLink wechat: %v", err)
	}
	wxTicket, err := f.svc.HandleOAuthLinkCallback(ctx, "app", "wechat", "wx_code_alice", wxState, "")
	if err != nil {
		t.Fatalf("HandleOAuthLinkCallback wechat: %v", err)
	}
	linkedWX, err := f.svc.CompleteOAuthLink(ctx, alicePrincipal, wxTicket)
	if err != nil {
		t.Fatalf("CompleteOAuthLink wechat: %v", err)
	}
	if linkedWX.ProviderID != "wechat" || linkedWX.Subject != "wx_union_1" || linkedWX.Email != "" || !linkedWX.CanUnlink {
		t.Fatalf("unexpected linked WeChat identity: %+v", linkedWX)
	}

	// 8. AllowedDomains is enforced on link callback.
	_, corpDeniedState, err := f.svc.StartOAuthLink(ctx, alicePrincipal, "corp-oidc", "http://127.0.0.1:8080/cb")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.HandleOAuthLinkCallback(ctx, "app", "corp-oidc", "denied", corpDeniedState, ""); !errors.Is(err, identity.ErrOAuthDomainDenied) {
		t.Fatalf("disallowed domain link = %v, want ErrOAuthDomainDenied", err)
	}

	// 9. Alice can unlink WeChat and GitHub because she has a local password.
	if err := f.svc.UnlinkOAuthIdentity(ctx, alicePrincipal, "wechat"); err != nil {
		t.Fatalf("UnlinkOAuthIdentity wechat: %v", err)
	}
	if err := f.svc.UnlinkOAuthIdentity(ctx, alicePrincipal, "wechat"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("double unlink = %v, want ErrNotFound", err)
	}
	if err := f.svc.UnlinkOAuthIdentity(ctx, alicePrincipal, "github"); err != nil {
		t.Fatalf("UnlinkOAuthIdentity github: %v", err)
	}

	// 10. Passwordless OAuth-only account lockout protection:
	// Provision Bob2 solely via GitHub AutoRegister (no local password).
	_, provState, err := f.svc.StartOAuth(ctx, "app", "github", "http://127.0.0.1:8080/cb")
	if err != nil {
		t.Fatal(err)
	}
	provExch, err := f.svc.HandleOAuthCallback(ctx, "app", "github", "gh_code_bob", provState, "")
	if err != nil {
		t.Fatal(err)
	}
	oauthOnlySess, _, err := f.svc.ExchangeOAuthCode(ctx, "app", provExch, "127.0.0.1", "ua", true)
	if err != nil {
		t.Fatal(err)
	}
	oauthOnlyPrincipal, _, err := f.svc.AuthenticateSession(ctx, "app", oauthOnlySess.Token)
	if err != nil {
		t.Fatal(err)
	}
	// Sole sign-in method: CanUnlink must be false and UnlinkOAuthIdentity must refuse.
	onlyLinks, err := f.svc.ListOAuthLinks(ctx, oauthOnlyPrincipal)
	if err != nil || len(onlyLinks.Identities) != 1 || onlyLinks.Identities[0].CanUnlink {
		t.Fatalf("expected sole OAuth identity CanUnlink=false, got %+v err=%v", onlyLinks.Identities, err)
	}
	if err := f.svc.UnlinkOAuthIdentity(ctx, oauthOnlyPrincipal, "github"); !errors.Is(err, identity.ErrCannotUnlinkLastAuthMethod) {
		t.Fatalf("unlink last auth method = %v, want ErrCannotUnlinkLastAuthMethod", err)
	}

	// Once the passwordless account links Corp OIDC as a second method, both become unlinkable!
	_, corpOKState, err := f.svc.StartOAuthLink(ctx, oauthOnlyPrincipal, "corp-oidc", "http://127.0.0.1:8080/cb")
	if err != nil {
		t.Fatal(err)
	}
	corpTicket, err := f.svc.HandleOAuthLinkCallback(ctx, "app", "corp-oidc", "ok", corpOKState, "")
	if err != nil {
		t.Fatal(err)
	}
	linkedCorp, err := f.svc.CompleteOAuthLink(ctx, oauthOnlyPrincipal, corpTicket)
	if err != nil || !linkedCorp.CanUnlink {
		t.Fatalf("second OAuth method should be unlinkable: %+v err=%v", linkedCorp, err)
	}
	if err := f.svc.UnlinkOAuthIdentity(ctx, oauthOnlyPrincipal, "github"); err != nil {
		t.Fatalf("unlink github with corp-oidc remaining failed: %v", err)
	}
	// Now corp-oidc is the last method and must be protected.
	if err := f.svc.UnlinkOAuthIdentity(ctx, oauthOnlyPrincipal, "corp-oidc"); !errors.Is(err, identity.ErrCannotUnlinkLastAuthMethod) {
		t.Fatalf("unlink final remaining OAuth method = %v, want ErrCannotUnlinkLastAuthMethod", err)
	}
	_ = oauth2.PresetGitHub
}
