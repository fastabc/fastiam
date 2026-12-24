package iam

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

const (
	oidcConsentTTL     = 5 * time.Minute
	oidcAuthCodeTTL    = 5 * time.Minute
	oidcAccessTokenTTL = 15 * time.Minute
)

// OIDCDiscovery describes an embedded Realm's OAuth 2.0 authorization service.
// Despite its historical name, this is not an OpenID Connect Provider discovery
// document: the local service does not issue ID tokens or publish signing keys.
type OIDCDiscovery struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint"`
	RevocationEndpoint                string   `json:"revocation_endpoint"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	// SubjectTypesSupported is retained for hosts that extend the document.
	// The embedded OAuth service does not populate this OIDC-specific field.
	SubjectTypesSupported []string `json:"subject_types_supported,omitempty"`
}

// AuthorizeRequest represents OAuth 2.0 authorization request parameters.
type AuthorizeRequest struct {
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
}

// ConsentChallenge is the single-use challenge presented to the logged-in user before issuing an auth code.
type ConsentChallenge struct {
	ConsentToken string `json:"consent_token"`
	RealmID      string `json:"realm_id"`
	ClientID     string `json:"client_id"`
	ClientName   string `json:"client_name"`
	RedirectURI  string `json:"redirect_uri"`
	Scope        string `json:"scope"`
}

// TokenExchangeRequest carries OAuth2 /token authorization_code exchange inputs.
type TokenExchangeRequest struct {
	GrantType    string
	Code         string
	RedirectURI  string
	ClientID     string
	ClientSecret string
	CodeVerifier string
}

// OIDCTokenResponse is an opaque OAuth 2.0 access-token response returned by
// OIDCServer.ExchangeCode or ExchangeClientCredentials. It contains no ID token.
type OIDCTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
	AccountID   string `json:"-"`
}

// OIDCUserInfo contains account information returned by OIDCServer.UserInfo, filtered by granted scopes.
type OIDCUserInfo struct {
	Subject           string `json:"sub"`
	RealmID           string `json:"realm_id"`
	Name              string `json:"name,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Picture           string `json:"picture,omitempty"`
	Email             string `json:"email,omitempty"`
}

type pendingOIDCConsent struct {
	RealmID             string    `json:"realm_id"`
	AccountID           string    `json:"account_id"`
	SessionID           string    `json:"session_id"`
	ClientID            string    `json:"client_id"`
	ClientRevision      int64     `json:"client_revision"`
	RedirectURI         string    `json:"redirect_uri"`
	Scope               string    `json:"scope"`
	State               string    `json:"state,omitempty"`
	Nonce               string    `json:"nonce,omitempty"`
	CodeChallenge       string    `json:"code_challenge,omitempty"`
	CodeChallengeMethod string    `json:"code_challenge_method,omitempty"`
	ExpiresAt           time.Time `json:"expires_at"`
}

// OIDCServer implements an embedded per-Realm OAuth 2.0 authorization-code
// service, including PKCE S256, opaque access tokens, consent and account
// information. It also supports a separately enabled client_credentials grant.
// It is not an OpenID Connect Provider (OP); external OIDC login is a distinct
// relying-party flow. Hosts own the HTTP endpoints and client wiring.
type OIDCServer struct {
	auth *AuthService
}

// NewOIDCServer constructs a per-Realm OIDCServer sharing auth's storage, clients, and cryptographic rings.
func NewOIDCServer(auth *AuthService) *OIDCServer {
	return &OIDCServer{auth: auth}
}

// DiscoveryDocument builds OAuth authorization-server metadata for the
// conventional host routes for realmID. It does not mount or probe endpoints.
// Before publishing it, a host must ensure the routes, grant types, token
// endpoint auth methods and scopes match what that host actually exposes.
// profile and email are the built-in account-information scopes, not an
// exhaustive registry of client-specific scopes. The historical openid scope
// may remain in client grants but does not imply ID token issuance.
// Do not publish this document as a complete OpenID Provider configuration.
func (s *OIDCServer) DiscoveryDocument(issuerBaseURL, realmID string) OIDCDiscovery {
	base := strings.TrimRight(strings.TrimSpace(issuerBaseURL), "/")
	realmBase := base + "/api/v1/realms/" + url.PathEscape(strings.TrimSpace(realmID))
	authBase := realmBase + "/auth/oauth2"
	return OIDCDiscovery{
		Issuer:                            realmBase,
		AuthorizationEndpoint:             authBase + "/authorize",
		TokenEndpoint:                     authBase + "/token",
		UserInfoEndpoint:                  authBase + "/userinfo",
		RevocationEndpoint:                authBase + "/revoke",
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"client_secret_post", "client_secret_basic", "none"},
		ScopesSupported:                   []string{"profile", "email"},
	}
}

// BeginAuthorization validates the client, redirect_uri, PKCE S256 challenge, and scopes,
// returning a single-use consent challenge bound to the caller's interactive session and Client.Revision.
func (s *OIDCServer) BeginAuthorization(ctx context.Context, realmID string, principal domainid.Principal, req AuthorizeRequest) (ConsentChallenge, error) {
	rm, err := s.auth.realms.Get(ctx, realmID)
	if err != nil {
		return ConsentChallenge{}, err
	}
	if !rm.Enabled {
		return ConsentChallenge{}, ErrRealmDisabled
	}
	if principal.RealmID != rm.ID || principal.AccountID == "" || principal.SessionID == "" || principal.Ceiling != nil || !s.interactiveHuman(ctx, rm.ID, principal.AccountID) {
		return ConsentChallenge{}, ErrUnauthorized
	}
	if len(req.State) > 2048 || len(req.Scope) > 512 || len(req.Nonce) > 512 {
		return ConsentChallenge{}, ErrInvalidGrant
	}

	c, err := s.enabledClient(ctx, rm.ID, req.ClientID)
	if err != nil {
		return ConsentChallenge{}, err
	}
	if c.ClientCredentials != nil || !slices.Contains(c.RedirectURIs, req.RedirectURI) {
		return ConsentChallenge{}, ErrInvalidRedirectURI
	}

	// Enforce PKCE S256 strictly whenever required by client policy or supplied in request.
	if req.CodeChallenge == "" {
		if c.Public || c.RequirePKCE || req.CodeChallengeMethod != "" {
			return ConsentChallenge{}, ErrPKCERequired
		}
	} else {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(req.CodeChallenge)
		if req.CodeChallengeMethod != oauth2.PKCEChallengeMethodS256 || len(req.CodeChallenge) != 43 || err != nil || len(decoded) != sha256.Size {
			return ConsentChallenge{}, ErrPKCERequired
		}
	}

	requested := strings.Fields(req.Scope)
	if len(requested) == 0 {
		requested = c.AllowedScopes
	}
	if len(requested) == 0 {
		return ConsentChallenge{}, ErrInvalidScope
	}
	for _, sc := range requested {
		if !slices.Contains(c.AllowedScopes, sc) {
			return ConsentChallenge{}, ErrInvalidScope
		}
	}
	normalizedScope := strings.Join(requested, " ")

	now := s.auth.now().UTC()
	pending := pendingOIDCConsent{
		RealmID:             rm.ID,
		AccountID:           principal.AccountID,
		SessionID:           principal.SessionID,
		ClientID:            c.ID,
		ClientRevision:      c.Revision,
		RedirectURI:         req.RedirectURI,
		Scope:               normalizedScope,
		State:               req.State,
		Nonce:               req.Nonce,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		ExpiresAt:           now.Add(oidcConsentTTL),
	}
	raw, digest, err := s.auth.tokens.Issue(s.auth.tokenPolicy.OIDCConsentPrefixFor(rm.ID), cryptox.Domain("oidc", "consent", rm.ID))
	if err != nil {
		return ConsentChallenge{}, err
	}
	payload, err := json.Marshal(pending)
	if err != nil {
		return ConsentChallenge{}, err
	}
	if err := s.auth.ephemeral.Set(ctx, "oidcconsent", digest, payload, oidcConsentTTL); err != nil {
		return ConsentChallenge{}, err
	}
	return ConsentChallenge{
		ConsentToken: raw,
		RealmID:      rm.ID,
		ClientID:     c.ID,
		ClientName:   c.Name,
		RedirectURI:  req.RedirectURI,
		Scope:        normalizedScope,
	}, nil
}

// CompleteAuthorization consumes the consent challenge and either persists a single-use
// authorization code (returning the redirect URL with code & state) or redirects with access_denied.
func (s *OIDCServer) CompleteAuthorization(ctx context.Context, realmID string, principal domainid.Principal, consentToken string, allow bool) (string, error) {
	rm, err := s.auth.realms.Get(ctx, realmID)
	if err != nil {
		return "", err
	}
	if !rm.Enabled {
		return "", ErrRealmDisabled
	}
	if principal.RealmID != rm.ID || principal.AccountID == "" || principal.SessionID == "" || principal.Ceiling != nil || !s.interactiveHuman(ctx, rm.ID, principal.AccountID) {
		return "", ErrUnauthorized
	}

	digest, err := s.auth.tokens.Hash(s.auth.tokenPolicy.OIDCConsentPrefixFor(rm.ID), cryptox.Domain("oidc", "consent", rm.ID), strings.TrimSpace(consentToken))
	if err != nil {
		return "", ErrInvalidGrant
	}
	rawBytes, ok, err := s.auth.ephemeral.GetAndDelete(ctx, "oidcconsent", digest)
	if err != nil {
		return "", err
	}
	var pending pendingOIDCConsent
	now := s.auth.now().UTC()
	if !ok || json.Unmarshal(rawBytes, &pending) != nil || !now.Before(pending.ExpiresAt) {
		return "", ErrInvalidGrant
	}
	if pending.RealmID != rm.ID || pending.AccountID != principal.AccountID || pending.SessionID != principal.SessionID {
		return "", ErrInvalidGrant
	}

	c, err := s.enabledClient(ctx, rm.ID, pending.ClientID)
	if err != nil {
		return "", err
	}
	if c.ClientCredentials != nil || c.Revision != pending.ClientRevision || !slices.Contains(c.RedirectURIs, pending.RedirectURI) {
		return "", ErrInvalidGrant
	}

	u, err := url.Parse(pending.RedirectURI)
	if err != nil {
		return "", ErrInvalidRedirectURI
	}
	q := u.Query()
	if allow {
		codeRaw, codeHash, err := s.auth.tokens.Issue(s.auth.tokenPolicy.OIDCCodePrefixFor(rm.ID), cryptox.Domain("oidc", "code", rm.ID))
		if err != nil {
			return "", err
		}
		if err := s.auth.store.CreateOAuthAuthCode(ctx, domainid.OAuthAuthCode{
			CodeHash:            codeHash,
			RealmID:             rm.ID,
			ClientID:            c.ID,
			AccountID:           pending.AccountID,
			RedirectURI:         pending.RedirectURI,
			Scope:               pending.Scope,
			Nonce:               pending.Nonce,
			CodeChallenge:       pending.CodeChallenge,
			CodeChallengeMethod: pending.CodeChallengeMethod,
			ClientRevision:      c.Revision,
			ExpiresAt:           now.Add(oidcAuthCodeTTL),
			CreatedAt:           now,
		}); err != nil {
			return "", err
		}
		q.Set("code", codeRaw)
	} else {
		q.Set("error", "access_denied")
	}
	if pending.State != "" {
		q.Set("state", pending.State)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ExchangeCode verifies client credentials, atomically consumes the single-use authorization code,
// verifies PKCE S256 code_verifier, and persists a hashed Bearer access token.
func (s *OIDCServer) ExchangeCode(ctx context.Context, realmID string, req TokenExchangeRequest) (OIDCTokenResponse, error) {
	if req.GrantType != "authorization_code" {
		return OIDCTokenResponse{}, ErrUnsupportedGrantType
	}
	rm, err := s.auth.realms.Get(ctx, realmID)
	if err != nil {
		return OIDCTokenResponse{}, err
	}
	if !rm.Enabled {
		return OIDCTokenResponse{}, ErrRealmDisabled
	}

	c, err := s.enabledClient(ctx, rm.ID, req.ClientID)
	if err != nil {
		return OIDCTokenResponse{}, err
	}
	if c.ClientCredentials != nil || !s.auth.clients.VerifySecret(c, req.ClientSecret) {
		return OIDCTokenResponse{}, ErrInvalidClientSecret
	}

	codeHash, err := s.auth.tokens.Hash(s.auth.tokenPolicy.OIDCCodePrefixFor(rm.ID), cryptox.Domain("oidc", "code", rm.ID), strings.TrimSpace(req.Code))
	if err != nil {
		return OIDCTokenResponse{}, ErrInvalidGrant
	}
	now := s.auth.now().UTC()
	var (
		authErr error
		out     OIDCTokenResponse
	)
	txErr := s.auth.withAuditTx(ctx, func(tx storage.Store) error {
		authCode, err := tx.ConsumeOAuthAuthCode(ctx, codeHash, now)
		if errors.Is(err, domain.ErrNotFound) {
			return ErrInvalidGrant
		}
		if err != nil {
			return err
		}
		if authCode.RealmID != rm.ID || authCode.ClientID != c.ID || authCode.ClientRevision != c.Revision || authCode.RedirectURI != req.RedirectURI {
			// Commit the single-use code consumption so mismatched probes cannot replay it.
			authErr = ErrInvalidGrant
			return nil
		}

		if authCode.CodeChallenge != "" {
			if authCode.CodeChallengeMethod != oauth2.PKCEChallengeMethodS256 ||
				!oauth2.VerifyPKCE(req.CodeVerifier, authCode.CodeChallenge) {
				// Commit consumption on PKCE mismatch to prevent brute-force retries.
				authErr = ErrInvalidCodeVerifier
				return nil
			}
		} else if c.Public || c.RequirePKCE || req.CodeVerifier != "" {
			authErr = ErrInvalidCodeVerifier
			return nil
		}

		rawTok, tokHash, err := s.auth.tokens.Issue(s.auth.tokenPolicy.OIDCTokenPrefixFor(rm.ID), cryptox.Domain("oidc", "access_token", rm.ID))
		if err != nil {
			return err
		}
		rec := domainid.OAuthAccessToken{
			TokenHash:      tokHash,
			RealmID:        rm.ID,
			ClientID:       c.ID,
			AccountID:      authCode.AccountID,
			Scope:          authCode.Scope,
			ClientRevision: c.Revision,
			ExpiresAt:      now.Add(oidcAccessTokenTTL),
			CreatedAt:      now,
		}
		if err := tx.CreateOAuthAccessToken(ctx, rec); err != nil {
			return err
		}
		if err := s.auth.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      authCode.AccountID,
			ScopeID:      rm.RootScopeID,
			ResourceType: "client",
			ResourceID:   c.ID,
			Source:       "identity",
			Action:       domainaudit.ActionOIDCCodeExchange,
			Target:       c.ID,
			Result:       domainaudit.OutcomeSuccess,
			Detail:       map[string]any{"client_id": c.ID, "scope": authCode.Scope},
			OccurredAt:   now,
		}); err != nil {
			return err
		}
		out = OIDCTokenResponse{
			AccessToken: rawTok,
			TokenType:   "Bearer",
			ExpiresIn:   int(oidcAccessTokenTTL / time.Second),
			Scope:       authCode.Scope,
			AccountID:   authCode.AccountID,
		}
		return nil
	})
	if txErr != nil {
		return OIDCTokenResponse{}, txErr
	}
	if authErr != nil {
		return OIDCTokenResponse{}, authErr
	}
	return out, nil
}

// VerifyAccessToken validates a Realm-scoped OAuth access token and re-checks both the
// Client's current enabled state / Revision and the Account's current availability.
func (s *OIDCServer) VerifyAccessToken(ctx context.Context, realmID, rawToken string) (domainid.OAuthAccessToken, domainid.Account, error) {
	rm, err := s.auth.realms.Get(ctx, realmID)
	if err != nil {
		return domainid.OAuthAccessToken{}, domainid.Account{}, ErrInvalidAccessToken
	}
	if !rm.Enabled {
		return domainid.OAuthAccessToken{}, domainid.Account{}, ErrInvalidAccessToken
	}
	tokHash, err := s.auth.tokens.Hash(s.auth.tokenPolicy.OIDCTokenPrefixFor(rm.ID), cryptox.Domain("oidc", "access_token", rm.ID), strings.TrimSpace(rawToken))
	if err != nil {
		return domainid.OAuthAccessToken{}, domainid.Account{}, ErrInvalidAccessToken
	}
	tok, err := s.auth.store.GetOAuthAccessToken(ctx, tokHash)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.OAuthAccessToken{}, domainid.Account{}, ErrInvalidAccessToken
	}
	if err != nil {
		return domainid.OAuthAccessToken{}, domainid.Account{}, err
	}
	now := s.auth.now().UTC()
	if tok.Audience != nil || tok.RealmID != rm.ID || tok.RevokedAt != nil || !now.Before(tok.ExpiresAt) {
		return domainid.OAuthAccessToken{}, domainid.Account{}, ErrInvalidAccessToken
	}
	c, err := s.enabledClient(ctx, rm.ID, tok.ClientID)
	if err != nil || c.Revision != tok.ClientRevision {
		return domainid.OAuthAccessToken{}, domainid.Account{}, ErrInvalidAccessToken
	}
	acc, err := s.auth.store.GetAccount(ctx, rm.ID, tok.AccountID)
	if err != nil || accountAvailable(acc, now) != nil {
		return domainid.OAuthAccessToken{}, domainid.Account{}, ErrInvalidAccessToken
	}
	return tok, acc, nil
}

// UserInfo verifies rawAccessToken and returns account information with
// OIDC-style field names, filtered by granted scopes. This is not an OIDC
// authentication assertion and cannot substitute for an ID token.
func (s *OIDCServer) UserInfo(ctx context.Context, realmID, rawAccessToken string) (OIDCUserInfo, error) {
	tok, acc, err := s.VerifyAccessToken(ctx, realmID, rawAccessToken)
	if err != nil {
		return OIDCUserInfo{}, err
	}
	scopes := strings.Fields(tok.Scope)
	info := OIDCUserInfo{
		Subject: acc.ID,
		RealmID: acc.RealmID,
	}
	if slices.Contains(scopes, "profile") {
		info.Name = acc.DisplayName
		info.PreferredUsername = acc.Username
		info.Picture = acc.AvatarURL
	}
	if slices.Contains(scopes, "email") {
		info.Email = acc.Email
	}
	return info, nil
}

// RevokeAccessToken revokes a Realm-scoped OAuth access token.
func (s *OIDCServer) RevokeAccessToken(ctx context.Context, realmID, rawAccessToken string) error {
	realmID = strings.TrimSpace(realmID)
	tokHash, err := s.auth.tokens.Hash(s.auth.tokenPolicy.OIDCTokenPrefixFor(realmID), cryptox.Domain("oidc", "access_token", realmID), strings.TrimSpace(rawAccessToken))
	if err != nil {
		return nil // RFC 7009: invalid tokens succeed silently
	}
	tok, err := s.auth.store.GetOAuthAccessToken(ctx, tokHash)
	if errors.Is(err, domain.ErrNotFound) || tok.RealmID != realmID {
		return nil
	}
	if err != nil {
		return err
	}
	return s.auth.store.RevokeOAuthAccessToken(ctx, tokHash)
}

func (s *OIDCServer) enabledClient(ctx context.Context, realmID, clientID string) (domainid.Client, error) {
	c, err := s.auth.store.GetClient(ctx, realmID, strings.TrimSpace(clientID))
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Client{}, ErrClientNotFound
	}
	if err != nil {
		return domainid.Client{}, err
	}
	if !c.Enabled {
		return domainid.Client{}, ErrClientDisabled
	}
	return c, nil
}

// Interactive browser consent belongs to an active human, not a service
// account that happens to hold an older password login session.
func (s *OIDCServer) interactiveHuman(ctx context.Context, realmID, accountID string) bool {
	a, err := s.auth.store.GetAccount(ctx, realmID, accountID)
	return err == nil && a.Kind == domainid.AccountKindHuman && accountAvailable(a, s.auth.now().UTC()) == nil
}
