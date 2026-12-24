package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/authkit/password"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

const (
	oauthStatePrefix        = "oauthstate_"
	oauthLinkStatePrefix    = "oauthlinkstate_"
	oauthExchangePrefix     = "oauthexchange_"
	oauthLinkPrefix         = "oauthlink_"
	oauthLinkCompletePrefix = "oauthlinkdone_"
	oauthMFAPrefix          = "fd_omfa_"
	oauthMFAChallengeTTL    = 3 * time.Minute
	oauthLinkCompleteTTL    = 2 * time.Minute
	oauthMFAMaxAttempts     = 5
)

// IsOAuthLinkState reports whether state was issued for an authenticated account-linking flow.
// Hosts sharing a single OAuth callback URL between login and linking can use this to dispatch
// cleanly to HandleOAuthLinkCallback versus HandleOAuthCallback.
func IsOAuthLinkState(state string) bool {
	return strings.HasPrefix(strings.TrimSpace(state), oauthLinkStatePrefix)
}

// OAuthProviderSummary describes an enabled OAuth2/OIDC provider safe to display to end users.
type OAuthProviderSummary struct {
	ID   string           `json:"id"`
	Name string           `json:"name"`
	Kind domainid.IdPKind `json:"kind"`
}

// LinkedOAuthIdentity describes a linked external OAuth/OIDC identity belonging to an account.
type LinkedOAuthIdentity struct {
	ProviderID    string           `json:"provider_id"`
	ProviderName  string           `json:"provider_name,omitempty"`
	ProviderKind  domainid.IdPKind `json:"provider_kind,omitempty"`
	Issuer        string           `json:"issuer"`
	Subject       string           `json:"subject"`
	Email         string           `json:"email,omitempty"`
	EmailVerified bool             `json:"email_verified,omitempty"`
	CreatedAt     time.Time        `json:"created_at"`
	CanUnlink     bool             `json:"can_unlink"`
}

// OAuthAccountLinks aggregates enabled OAuth providers in the caller's realm and their linked bindings.
type OAuthAccountLinks struct {
	Providers  []OAuthProviderSummary `json:"providers"`
	Identities []LinkedOAuthIdentity  `json:"identities"`
}

// OAuthMFAChallengeError is returned by ExchangeOAuthCode when the external OAuth
// authorization exchange succeeded (and the single-use oauth_code has been consumed),
// but the account requires a second-stage MFA verification via VerifyOAuthMFAChallenge.
type OAuthMFAChallengeError struct {
	ChallengeToken string
}

func (e *OAuthMFAChallengeError) Error() string {
	return ErrTOTPRequired.Error()
}

func (e *OAuthMFAChallengeError) Unwrap() error {
	return ErrTOTPRequired
}

type oauthStateEntry struct {
	RealmID      string `json:"realm_id"`
	ProviderID   string `json:"provider_id"`
	Fingerprint  string `json:"fingerprint"`
	CodeVerifier string `json:"code_verifier,omitempty"`
	Nonce        string `json:"nonce,omitempty"`
	RedirectURI  string `json:"redirect_uri"`
}

type oauthLinkStateEntry struct {
	RealmID      string `json:"realm_id"`
	ProviderID   string `json:"provider_id"`
	Fingerprint  string `json:"fingerprint"`
	AccountID    string `json:"account_id"`
	SessionID    string `json:"session_id"`
	CodeVerifier string `json:"code_verifier,omitempty"`
	Nonce        string `json:"nonce,omitempty"`
	RedirectURI  string `json:"redirect_uri"`
}

type oauthPendingEntry struct {
	RealmID     string                 `json:"realm_id"`
	ProviderID  string                 `json:"provider_id"`
	Fingerprint string                 `json:"fingerprint"`
	AccountID   string                 `json:"account_id"`
	Profile     oauth2.ExternalProfile `json:"profile"`
}

type oauthLinkPendingEntry struct {
	RealmID     string                 `json:"realm_id"`
	ProviderID  string                 `json:"provider_id"`
	Fingerprint string                 `json:"fingerprint"`
	AccountID   string                 `json:"account_id"`
	SessionID   string                 `json:"session_id"`
	Profile     oauth2.ExternalProfile `json:"profile"`
}

type oauthMFAChallengeEntry struct {
	oauthPendingEntry
	Attempts  int       `json:"attempts"`
	ExpiresAt time.Time `json:"expires_at"`
}

// StartOAuth begins an RFC 6749 + PKCE S256 OAuth2/OIDC flow for a Realm-scoped IdP.
// State, PKCE verifier, and nonce are bound to (realmID, providerID, provider fingerprint) in EphemeralStore.
func (s *AuthService) StartOAuth(ctx context.Context, realmID, providerID, redirectURI string) (authURL string, state string, err error) {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return "", "", err
	}
	if !rm.Enabled {
		return "", "", ErrRealmDisabled
	}
	idp, err := s.idps.Get(ctx, rm.ID, providerID)
	if err != nil {
		return "", "", err
	}
	if !idp.Enabled {
		return "", "", ErrIdPDisabled
	}
	if !isOAuthIdPKind(idp.Kind) {
		return "", "", fmt.Errorf("%w: provider %q is not an OAuth2/OIDC provider", ErrInvalidIdP, idp.ID)
	}
	cfg, err := s.idps.DecryptOAuthConfig(idp)
	if err != nil {
		return "", "", err
	}
	prov, err := s.idps.buildOAuthProvider(idp, cfg)
	if err != nil {
		return "", "", err
	}

	resolvedRedirect := strings.TrimSpace(cfg.RedirectURL)
	if resolvedRedirect == "" {
		resolvedRedirect = strings.TrimSpace(redirectURI)
	}
	if err := oauth2.ValidateEndpointURLWithOptions(resolvedRedirect, s.allowPrivateOAuthIPs); err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidRedirectURI, err)
	}

	var (
		pkce  oauth2.PKCE
		nonce string
	)
	if prov.UsesPKCE() {
		pkce, err = oauth2.GeneratePKCE()
		if err != nil {
			return "", "", err
		}
	}
	nonce, err = oauth2.GenerateNonce()
	if err != nil {
		return "", "", err
	}

	entry := oauthStateEntry{
		RealmID:      rm.ID,
		ProviderID:   idp.ID,
		Fingerprint:  prov.RegistrationFingerprint(),
		CodeVerifier: pkce.Verifier,
		Nonce:        nonce,
		RedirectURI:  resolvedRedirect,
	}
	state, err = s.putOAuthEphemeral(ctx, "oauthstate", oauthStatePrefix, rm.ID, entry, 10*time.Minute)
	if err != nil {
		return "", "", err
	}
	authURL, err = s.oauthClient.BuildAuthURL(prov, oauth2.AuthURLParams{
		RedirectURI:   resolvedRedirect,
		State:         state,
		Nonce:         nonce,
		CodeChallenge: pkce.Challenge,
	})
	if err != nil {
		return "", "", err
	}
	return authURL, state, nil
}

// HandleOAuthCallback atomically consumes state, exchanges the authorization code with the upstream IdP
// using the stored PKCE verifier, verifies user claims, and returns a 30-second one-time exchange code
// (never directly minting a session from a callback, and never trusting raw client-supplied subjects).
// On email collision with an existing unlinked account, returns a 5-minute link code + ErrEmailLinkConfirmationRequired.
func (s *AuthService) HandleOAuthCallback(ctx context.Context, realmID, providerID, code, state, appleUserJSON string) (string, error) {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return "", err
	}
	if !rm.Enabled {
		return "", ErrRealmDisabled
	}
	providerID = strings.ToLower(strings.TrimSpace(providerID))
	code = strings.TrimSpace(code)
	if code == "" || strings.TrimSpace(state) == "" {
		return "", ErrOAuthInvalidState
	}

	var entry oauthStateEntry
	if err := s.takeOAuthEphemeral(ctx, "oauthstate", oauthStatePrefix, rm.ID, state, &entry); err != nil {
		return "", err
	}
	if entry.RealmID != rm.ID || entry.ProviderID != providerID {
		return "", ErrOAuthInvalidState
	}

	idp, err := s.idps.Get(ctx, rm.ID, providerID)
	if err != nil {
		return "", err
	}
	if !idp.Enabled || !isOAuthIdPKind(idp.Kind) {
		return "", ErrIdPDisabled
	}
	cfg, err := s.idps.DecryptOAuthConfig(idp)
	if err != nil {
		return "", err
	}
	prov, err := s.idps.buildOAuthProvider(idp, cfg)
	if err != nil {
		return "", err
	}
	if prov.RegistrationFingerprint() != entry.Fingerprint {
		return "", ErrOAuthInvalidState
	}

	profile, _, err := s.oauthClient.ExchangeAndFetchUserInfo(ctx, prov, oauth2.ExchangeParams{
		Code:         code,
		RedirectURI:  entry.RedirectURI,
		CodeVerifier: entry.CodeVerifier,
	}, oauth2.FetchProfileOptions{
		Nonce:         entry.Nonce,
		AppleUserJSON: appleUserJSON,
	})
	if err != nil {
		return "", ErrUnauthorized
	}

	profile.Email = strings.ToLower(strings.TrimSpace(profile.Email))
	if profile.Email == "" {
		profile.Email = fmt.Sprintf("%s@%s.oauth.local", sanitizeEmailLocal(profile.Subject), idp.ID)
		profile.EmailVerified = false
	}
	if profile.DisplayName == "" {
		profile.DisplayName, _, _ = strings.Cut(profile.Email, "@")
	}
	if len(cfg.AllowedDomains) > 0 {
		if !profile.EmailVerified || !emailMatchesAllowedDomain(profile.Email, cfg.AllowedDomains) {
			return "", ErrOAuthDomainDenied
		}
	}

	accountID, err := s.lookupOrProvisionOAuthAccount(ctx, rm, idp, profile)
	pending := oauthPendingEntry{
		RealmID:     rm.ID,
		ProviderID:  idp.ID,
		Fingerprint: entry.Fingerprint,
		AccountID:   accountID,
		Profile:     profile,
	}
	if errors.Is(err, ErrEmailLinkConfirmationRequired) {
		if !profile.EmailVerified {
			return "", ErrEmailLinkConfirmationRequired
		}
		linkCode, e := s.putOAuthEphemeral(ctx, "oauthlink", oauthLinkPrefix, rm.ID, pending, 5*time.Minute)
		if e != nil {
			return "", e
		}
		return linkCode, ErrEmailLinkConfirmationRequired
	}
	if err != nil {
		return "", err
	}
	return s.putOAuthEphemeral(ctx, "oauthexchange", oauthExchangePrefix, rm.ID, pending, 30*time.Second)
}

// ExchangeOAuthCode atomically consumes a 30-second single-use exchange code returned by HandleOAuthCallback.
// If the account requires TOTP verification under the realm's MFA policy, the verified pending identity is
// persisted into the "oauthmfa" namespace with a 3-minute TTL ("fd_omfa_" prefix) and an
// *OAuthMFAChallengeError (unwrapping to ErrTOTPRequired) is returned so the client can complete Stage 2
// via VerifyOAuthMFAChallenge without losing the OAuth exchange.
func (s *AuthService) ExchangeOAuthCode(ctx context.Context, realmID, exchangeCode, ip, userAgent string, https bool) (SessionResult, oauth2.ExternalProfile, error) {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}
	if !rm.Enabled {
		return SessionResult{}, oauth2.ExternalProfile{}, ErrRealmDisabled
	}

	var pending oauthPendingEntry
	if err := s.takeOAuthEphemeral(ctx, "oauthexchange", oauthExchangePrefix, rm.ID, exchangeCode, &pending); err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}
	if pending.RealmID != rm.ID || pending.AccountID == "" {
		return SessionResult{}, oauth2.ExternalProfile{}, ErrOAuthInvalidState
	}

	idp, err := s.verifyPendingOAuthIdP(ctx, rm.ID, pending)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}

	acc, err := s.store.GetAccount(ctx, rm.ID, pending.AccountID)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, ErrUnauthorized
	}
	now := s.now().UTC()
	if availErr := accountAvailable(acc, now); availErr != nil {
		_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, acc.Email, ip, userAgent, "oauth:"+idp.ID, failureReasonForAvailability(availErr))
		return SessionResult{}, oauth2.ExternalProfile{}, availErr
	}

	activeTOTP, hasTOTP, err := s.activeTOTPCredential(ctx, s.store, rm.ID, acc.ID)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}
	if rm.AuthPolicy.MFAMode != domainid.MFAModeOff && hasTOTP {
		chalEntry := oauthMFAChallengeEntry{
			oauthPendingEntry: pending,
			ExpiresAt:         now.Add(oauthMFAChallengeTTL),
		}
		chalToken, err := s.putOAuthEphemeral(ctx, "oauthmfa", oauthMFAPrefix, rm.ID, chalEntry, oauthMFAChallengeTTL)
		if err != nil {
			return SessionResult{}, oauth2.ExternalProfile{}, err
		}
		return SessionResult{}, oauth2.ExternalProfile{}, &OAuthMFAChallengeError{ChallengeToken: chalToken}
	}

	res, err := s.issueSessionTx(ctx, rm, acc, "", activeTOTP.SecretHash, "", ip, userAgent, "oauth:"+idp.ID, https, now)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}
	return res, pending.Profile, nil
}

// VerifyOAuthMFAChallenge completes Stage 2 of an OAuth+MFA login using a challenge token issued by
// ExchangeOAuthCode together with either a 6-digit TOTP code (with step replay protection) or a one-time
// recovery code. Invalid codes below 5 attempts preserve the challenge token with its remaining TTL;
// on the 5th failure or rate-limit exhaustion the challenge token is deleted immediately, a login failure
// event is recorded, and ErrRateLimited is returned.
func (s *AuthService) VerifyOAuthMFAChallenge(ctx context.Context, realmID, challengeToken, totpOrRecoveryCode, ip, userAgent string, https bool) (SessionResult, oauth2.ExternalProfile, error) {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}
	if !rm.Enabled {
		return SessionResult{}, oauth2.ExternalProfile{}, ErrRealmDisabled
	}

	challengeToken = strings.TrimSpace(challengeToken)
	digest, err := s.tokens.Hash(oauthMFAPrefix, password.Domain("oauth", "oauthmfa", rm.ID), challengeToken)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, ErrOAuthInvalidState
	}

	rawBytes, ok, err := s.ephemeral.GetAndDelete(ctx, "oauthmfa", digest)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}
	var entry oauthMFAChallengeEntry
	if !ok || json.Unmarshal(rawBytes, &entry) != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, ErrOAuthInvalidState
	}
	if entry.RealmID != rm.ID || entry.AccountID == "" {
		return SessionResult{}, oauth2.ExternalProfile{}, ErrOAuthInvalidState
	}

	now := s.now().UTC()
	if !entry.ExpiresAt.IsZero() && !now.Before(entry.ExpiresAt) {
		return SessionResult{}, oauth2.ExternalProfile{}, ErrOAuthInvalidState
	}

	method := "oauth:" + entry.ProviderID
	rateKey := "oauth_mfa:" + rm.ID + ":" + digest
	if s.limiter != nil {
		allowed, _, err := s.limiter.Take(ctx, rateKey, oauthMFAMaxAttempts, oauthMFAChallengeTTL)
		if err != nil {
			s.reputOAuthMFAChallenge(ctx, digest, entry, now)
			return SessionResult{}, oauth2.ExternalProfile{}, err
		}
		if !allowed {
			_ = s.recordSimpleLoginFailure(ctx, rm.ID, entry.AccountID, entry.Profile.Email, ip, userAgent, method, "rate_limited")
			return SessionResult{}, oauth2.ExternalProfile{}, ErrRateLimited
		}
	}

	idp, err := s.verifyPendingOAuthIdP(ctx, rm.ID, entry.oauthPendingEntry)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}
	method = "oauth:" + idp.ID

	acc, err := s.store.GetAccount(ctx, rm.ID, entry.AccountID)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, ErrUnauthorized
	}
	if availErr := accountAvailable(acc, now); availErr != nil {
		_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, acc.Email, ip, userAgent, method, failureReasonForAvailability(availErr))
		return SessionResult{}, oauth2.ExternalProfile{}, availErr
	}

	activeTOTP, hasTOTP, err := s.activeTOTPCredential(ctx, s.store, rm.ID, acc.ID)
	if err != nil {
		s.reputOAuthMFAChallenge(ctx, digest, entry, now)
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}

	if rm.AuthPolicy.MFAMode != domainid.MFAModeOff && hasTOTP {
		failAttempt := func(reason string, retErr error) (SessionResult, oauth2.ExternalProfile, error) {
			entry.Attempts++
			if entry.Attempts >= oauthMFAMaxAttempts {
				_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, acc.Email, ip, userAgent, method, "rate_limited")
				return SessionResult{}, oauth2.ExternalProfile{}, ErrRateLimited
			}
			s.reputOAuthMFAChallenge(ctx, digest, entry, now)
			_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, acc.Email, ip, userAgent, method, reason)
			return SessionResult{}, oauth2.ExternalProfile{}, retErr
		}

		code := strings.TrimSpace(totpOrRecoveryCode)
		if code == "" {
			return failAttempt("invalid_totp", ErrTOTPRequired)
		}
		valid, err := s.verifyTOTPCredentialWithReplay(ctx, rm.ID, acc.ID, activeTOTP.SecretHash, code, now)
		if errors.Is(err, ErrTOTPReplayed) {
			return failAttempt("replayed_totp", ErrTOTPReplayed)
		}
		if err != nil {
			s.reputOAuthMFAChallenge(ctx, digest, entry, now)
			return SessionResult{}, oauth2.ExternalProfile{}, err
		}
		if !valid {
			redeemed, rErr := s.redeemRecoveryCode(ctx, rm, acc, code, now)
			if rErr != nil {
				s.reputOAuthMFAChallenge(ctx, digest, entry, now)
				return SessionResult{}, oauth2.ExternalProfile{}, rErr
			}
			if !redeemed {
				return failAttempt("invalid_totp", ErrInvalidTOTP)
			}
		}
	}

	if s.limiter != nil {
		_ = s.limiter.Reset(ctx, rateKey)
	}
	res, err := s.issueSessionTx(ctx, rm, acc, "", activeTOTP.SecretHash, "", ip, userAgent, method, https, now)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}
	return res, entry.Profile, nil
}

func (s *AuthService) verifyPendingOAuthIdP(ctx context.Context, realmID string, pending oauthPendingEntry) (domainid.IdentityProvider, error) {
	idp, err := s.idps.Get(ctx, realmID, pending.ProviderID)
	if err != nil || !idp.Enabled {
		return domainid.IdentityProvider{}, ErrUnauthorized
	}
	cfg, err := s.idps.DecryptOAuthConfig(idp)
	if err != nil {
		return domainid.IdentityProvider{}, ErrUnauthorized
	}
	prov, err := s.idps.buildOAuthProvider(idp, cfg)
	if err != nil || prov.RegistrationFingerprint() != pending.Fingerprint {
		return domainid.IdentityProvider{}, ErrUnauthorized
	}
	return idp, nil
}

func (s *AuthService) reputOAuthMFAChallenge(ctx context.Context, digest string, entry oauthMFAChallengeEntry, now time.Time) {
	remaining := entry.ExpiresAt.Sub(now)
	if remaining <= 0 {
		return
	}
	if b, err := json.Marshal(entry); err == nil {
		_ = s.ephemeral.Set(ctx, "oauthmfa", digest, b, remaining)
	}
}

// ConfirmOAuthLink binds a verified external identity to the currently authenticated human session
// after fresh proof of local password (and TOTP if enrolled).
func (s *AuthService) ConfirmOAuthLink(ctx context.Context, principal domainid.Principal, linkCode, currentPassword, totpCode string) error {
	if principal.RealmID == "" || principal.AccountID == "" || principal.SessionID == "" || principal.Ceiling != nil {
		return ErrUnauthorized
	}
	rm, err := s.realms.Get(ctx, principal.RealmID)
	if err != nil {
		return err
	}
	if !rm.Enabled || !rm.AuthPolicy.PasswordLoginEnabled {
		return ErrUnauthorized
	}

	var pending oauthPendingEntry
	if err := s.takeOAuthEphemeral(ctx, "oauthlink", oauthLinkPrefix, rm.ID, linkCode, &pending); err != nil {
		return err
	}
	if pending.RealmID != rm.ID || !pending.Profile.EmailVerified || pending.AccountID != principal.AccountID {
		return ErrUnauthorized
	}

	now := s.now().UTC()
	_, err = s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		acc, err := tx.GetAccount(ctx, rm.ID, principal.AccountID)
		if err != nil {
			return ErrUnauthorized
		}
		if accountAvailable(acc, now) != nil || !strings.EqualFold(acc.Email, pending.Profile.Email) {
			return ErrUnauthorized
		}
		pwCreds, err := tx.ListCredentials(ctx, rm.ID, acc.ID, domainid.CredentialTypePassword)
		if err != nil {
			return err
		}
		pwOK := false
		for _, c := range pwCreds {
			if c.RevokedAt == nil && s.hasher.Verify(currentPassword, c.SecretHash) {
				pwOK = true
				break
			}
		}
		if !pwOK {
			return ErrUnauthorized
		}
		if activeTOTP, hasTOTP, err := s.activeTOTPCredential(ctx, tx, rm.ID, acc.ID); err != nil {
			return err
		} else if hasTOTP && rm.AuthPolicy.MFAMode != domainid.MFAModeOff {
			ok, err := s.verifyTOTPCredentialWithReplay(ctx, rm.ID, acc.ID, activeTOTP.SecretHash, totpCode, now)
			if err != nil || !ok {
				return ErrUnauthorized
			}
		}
		sess, err := tx.GetSession(ctx, rm.ID, principal.SessionID)
		if err != nil || sess.AccountID != acc.ID || sess.RevokedAt != nil || !now.Before(sess.ExpiresAt) {
			return ErrUnauthorized
		}
		if err := ensureExternalIdentityBindable(ctx, tx, rm.ID, acc.ID, pending.ProviderID, pending.Profile.Issuer, pending.Profile.Subject); err != nil {
			return err
		}
		if err := tx.UpsertExternalIdentity(ctx, domainid.ExternalIdentity{
			RealmID:       rm.ID,
			ProviderID:    pending.ProviderID,
			Issuer:        pending.Profile.Issuer,
			Subject:       pending.Profile.Subject,
			AccountID:     acc.ID,
			Email:         pending.Profile.Email,
			EmailVerified: pending.Profile.EmailVerified,
			CreatedAt:     now,
		}); err != nil {
			return err
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      acc.ID,
			ActorName:    acc.DisplayName,
			ScopeID:      rm.RootScopeID,
			ResourceType: "external_identity",
			ResourceID:   pending.ProviderID + ":" + pending.Profile.Subject,
			Action:       "auth.oauth.link",
			Target:       pending.ProviderID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		})
	})
	return err
}

// ListOAuthLinks returns the enabled OAuth2/OIDC providers configured for the caller's realm
// together with the authenticated account's linked OAuth identities and unlink eligibility.
func (s *AuthService) ListOAuthLinks(ctx context.Context, principal domainid.Principal) (OAuthAccountLinks, error) {
	if err := requireInteractiveHumanPrincipal(principal); err != nil {
		return OAuthAccountLinks{}, err
	}
	rm, err := s.realms.Get(ctx, principal.RealmID)
	if err != nil {
		return OAuthAccountLinks{}, err
	}
	if !rm.Enabled {
		return OAuthAccountLinks{}, ErrRealmDisabled
	}
	now := s.now().UTC()
	acc, err := s.verifyLiveHumanSession(ctx, s.store, rm.ID, principal, now)
	if err != nil {
		return OAuthAccountLinks{}, err
	}

	enabledOAuth, err := s.idps.ListEnabledOAuth(ctx, rm.ID)
	if err != nil {
		return OAuthAccountLinks{}, err
	}
	allIdPs, err := s.store.ListIdentityProviders(ctx, rm.ID)
	if err != nil {
		return OAuthAccountLinks{}, err
	}
	idpByID := make(map[string]domainid.IdentityProvider, len(allIdPs))
	for _, p := range allIdPs {
		idpByID[p.ID] = p
	}
	exts, err := s.store.ListExternalIdentitiesByAccount(ctx, rm.ID, acc.ID)
	if err != nil {
		return OAuthAccountLinks{}, err
	}
	hasPassword, err := accountHasActivePassword(ctx, s.store, rm.ID, acc.ID)
	if err != nil {
		return OAuthAccountLinks{}, err
	}

	providers := make([]OAuthProviderSummary, 0, len(enabledOAuth))
	for _, p := range enabledOAuth {
		providers = append(providers, OAuthProviderSummary{ID: p.ID, Name: p.Name, Kind: p.Kind})
	}
	identities := make([]LinkedOAuthIdentity, 0, len(exts))
	for _, ext := range exts {
		idp, known := idpByID[ext.ProviderID]
		if known && idp.Kind == domainid.IdPKindLDAP {
			continue
		}
		name := ext.ProviderID
		var kind domainid.IdPKind
		if known {
			if idp.Name != "" {
				name = idp.Name
			}
			kind = idp.Kind
		}
		identities = append(identities, LinkedOAuthIdentity{
			ProviderID:    ext.ProviderID,
			ProviderName:  name,
			ProviderKind:  kind,
			Issuer:        ext.Issuer,
			Subject:       ext.Subject,
			Email:         ext.Email,
			EmailVerified: ext.EmailVerified,
			CreatedAt:     ext.CreatedAt,
			CanUnlink:     accountCanUnlinkIdentity(rm, hasPassword, idpByID, exts, ext),
		})
	}
	return OAuthAccountLinks{
		Providers:  providers,
		Identities: identities,
	}, nil
}

// StartOAuthLink initiates an authenticated PKCE S256 OAuth2/OIDC flow to bind an external
// identity to principal's account. Each account may bind at most one identity per provider.
func (s *AuthService) StartOAuthLink(ctx context.Context, principal domainid.Principal, providerID, redirectURI string) (authURL string, state string, err error) {
	if err := requireInteractiveHumanPrincipal(principal); err != nil {
		return "", "", err
	}
	rm, err := s.realms.Get(ctx, principal.RealmID)
	if err != nil {
		return "", "", err
	}
	if !rm.Enabled {
		return "", "", ErrRealmDisabled
	}
	now := s.now().UTC()
	acc, err := s.verifyLiveHumanSession(ctx, s.store, rm.ID, principal, now)
	if err != nil {
		return "", "", err
	}

	idp, err := s.idps.Get(ctx, rm.ID, providerID)
	if err != nil {
		return "", "", err
	}
	if !idp.Enabled {
		return "", "", ErrIdPDisabled
	}
	if !isOAuthIdPKind(idp.Kind) {
		return "", "", fmt.Errorf("%w: provider %q is not an OAuth2/OIDC provider", ErrInvalidIdP, idp.ID)
	}

	existing, err := s.store.ListExternalIdentitiesByAccount(ctx, rm.ID, acc.ID)
	if err != nil {
		return "", "", err
	}
	for _, ext := range existing {
		if ext.ProviderID == idp.ID {
			return "", "", ErrOAuthProviderAlreadyLinked
		}
	}

	cfg, err := s.idps.DecryptOAuthConfig(idp)
	if err != nil {
		return "", "", err
	}
	prov, err := s.idps.buildOAuthProvider(idp, cfg)
	if err != nil {
		return "", "", err
	}

	resolvedRedirect := strings.TrimSpace(cfg.RedirectURL)
	if resolvedRedirect == "" {
		resolvedRedirect = strings.TrimSpace(redirectURI)
	}
	if err := oauth2.ValidateEndpointURLWithOptions(resolvedRedirect, s.allowPrivateOAuthIPs); err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidRedirectURI, err)
	}

	var (
		pkce  oauth2.PKCE
		nonce string
	)
	if prov.UsesPKCE() {
		pkce, err = oauth2.GeneratePKCE()
		if err != nil {
			return "", "", err
		}
	}
	nonce, err = oauth2.GenerateNonce()
	if err != nil {
		return "", "", err
	}

	entry := oauthLinkStateEntry{
		RealmID:      rm.ID,
		ProviderID:   idp.ID,
		Fingerprint:  prov.RegistrationFingerprint(),
		AccountID:    acc.ID,
		SessionID:    principal.SessionID,
		CodeVerifier: pkce.Verifier,
		Nonce:        nonce,
		RedirectURI:  resolvedRedirect,
	}
	state, err = s.putOAuthEphemeral(ctx, "oauthlinkstate", oauthLinkStatePrefix, rm.ID, entry, 10*time.Minute)
	if err != nil {
		return "", "", err
	}
	authURL, err = s.oauthClient.BuildAuthURL(prov, oauth2.AuthURLParams{
		RedirectURI:   resolvedRedirect,
		State:         state,
		Nonce:         nonce,
		CodeChallenge: pkce.Challenge,
	})
	if err != nil {
		return "", "", err
	}
	return authURL, state, nil
}

// HandleOAuthLinkCallback atomically consumes an account-linking state issued by StartOAuthLink,
// exchanges the authorization code with the upstream IdP, verifies domain policy and conflict
// constraints, and returns a short-lived single-use link ticket bound to the initiating session.
// Finish binding by calling CompleteOAuthLink from the authenticated session.
func (s *AuthService) HandleOAuthLinkCallback(ctx context.Context, realmID, providerID, code, state, appleUserJSON string) (string, error) {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return "", err
	}
	if !rm.Enabled {
		return "", ErrRealmDisabled
	}
	providerID = strings.ToLower(strings.TrimSpace(providerID))
	code = strings.TrimSpace(code)
	if code == "" || strings.TrimSpace(state) == "" {
		return "", ErrOAuthInvalidState
	}

	var entry oauthLinkStateEntry
	if err := s.takeOAuthEphemeral(ctx, "oauthlinkstate", oauthLinkStatePrefix, rm.ID, state, &entry); err != nil {
		return "", err
	}
	if entry.RealmID != rm.ID || entry.ProviderID != providerID || entry.AccountID == "" || entry.SessionID == "" {
		return "", ErrOAuthInvalidState
	}

	idp, err := s.idps.Get(ctx, rm.ID, providerID)
	if err != nil {
		return "", err
	}
	if !idp.Enabled || !isOAuthIdPKind(idp.Kind) {
		return "", ErrIdPDisabled
	}
	cfg, err := s.idps.DecryptOAuthConfig(idp)
	if err != nil {
		return "", err
	}
	prov, err := s.idps.buildOAuthProvider(idp, cfg)
	if err != nil {
		return "", err
	}
	if prov.RegistrationFingerprint() != entry.Fingerprint {
		return "", ErrOAuthInvalidState
	}

	profile, _, err := s.oauthClient.ExchangeAndFetchUserInfo(ctx, prov, oauth2.ExchangeParams{
		Code:         code,
		RedirectURI:  entry.RedirectURI,
		CodeVerifier: entry.CodeVerifier,
	}, oauth2.FetchProfileOptions{
		Nonce:         entry.Nonce,
		AppleUserJSON: appleUserJSON,
	})
	if err != nil {
		return "", ErrUnauthorized
	}

	profile.Email = strings.ToLower(strings.TrimSpace(profile.Email))
	if len(cfg.AllowedDomains) > 0 {
		if profile.Email == "" || !profile.EmailVerified || !emailMatchesAllowedDomain(profile.Email, cfg.AllowedDomains) {
			return "", ErrOAuthDomainDenied
		}
	}

	if err := ensureExternalIdentityBindable(ctx, s.store, rm.ID, entry.AccountID, idp.ID, profile.Issuer, profile.Subject); err != nil {
		return "", err
	}

	pending := oauthLinkPendingEntry{
		RealmID:     rm.ID,
		ProviderID:  idp.ID,
		Fingerprint: entry.Fingerprint,
		AccountID:   entry.AccountID,
		SessionID:   entry.SessionID,
		Profile:     profile,
	}
	return s.putOAuthEphemeral(ctx, "oauthlinkdone", oauthLinkCompletePrefix, rm.ID, pending, oauthLinkCompleteTTL)
}

// CompleteOAuthLink atomically consumes a single-use link ticket from HandleOAuthLinkCallback,
// verifies that principal matches the initiating live human session, enforces ownership and
// single-binding-per-provider invariants transactionally, persists the binding, and records audit.
func (s *AuthService) CompleteOAuthLink(ctx context.Context, principal domainid.Principal, linkTicket string) (LinkedOAuthIdentity, error) {
	if err := requireInteractiveHumanPrincipal(principal); err != nil {
		return LinkedOAuthIdentity{}, err
	}
	rm, err := s.realms.Get(ctx, principal.RealmID)
	if err != nil {
		return LinkedOAuthIdentity{}, err
	}
	if !rm.Enabled {
		return LinkedOAuthIdentity{}, ErrRealmDisabled
	}

	var pending oauthLinkPendingEntry
	if err := s.takeOAuthEphemeral(ctx, "oauthlinkdone", oauthLinkCompletePrefix, rm.ID, linkTicket, &pending); err != nil {
		return LinkedOAuthIdentity{}, err
	}
	if pending.RealmID != rm.ID || pending.AccountID != principal.AccountID || pending.SessionID != principal.SessionID {
		return LinkedOAuthIdentity{}, ErrOAuthInvalidState
	}

	idp, err := s.verifyPendingOAuthIdP(ctx, rm.ID, oauthPendingEntry{
		RealmID:     pending.RealmID,
		ProviderID:  pending.ProviderID,
		Fingerprint: pending.Fingerprint,
		AccountID:   pending.AccountID,
		Profile:     pending.Profile,
	})
	if err != nil {
		return LinkedOAuthIdentity{}, err
	}

	now := s.now().UTC()
	var linked LinkedOAuthIdentity
	_, err = s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		acc, err := s.verifyLiveHumanSession(ctx, tx, rm.ID, principal, now)
		if err != nil {
			return err
		}
		if err := ensureExternalIdentityBindable(ctx, tx, rm.ID, acc.ID, idp.ID, pending.Profile.Issuer, pending.Profile.Subject); err != nil {
			return err
		}
		ext := domainid.ExternalIdentity{
			RealmID:       rm.ID,
			ProviderID:    idp.ID,
			Issuer:        pending.Profile.Issuer,
			Subject:       pending.Profile.Subject,
			AccountID:     acc.ID,
			Email:         pending.Profile.Email,
			EmailVerified: pending.Profile.EmailVerified,
			CreatedAt:     now,
		}
		if err := tx.UpsertExternalIdentity(ctx, ext); err != nil {
			return err
		}
		allIdPs, err := tx.ListIdentityProviders(ctx, rm.ID)
		if err != nil {
			return err
		}
		idpByID := make(map[string]domainid.IdentityProvider, len(allIdPs))
		for _, p := range allIdPs {
			idpByID[p.ID] = p
		}
		exts, err := tx.ListExternalIdentitiesByAccount(ctx, rm.ID, acc.ID)
		if err != nil {
			return err
		}
		hasPassword, err := accountHasActivePassword(ctx, tx, rm.ID, acc.ID)
		if err != nil {
			return err
		}
		name := idp.Name
		if name == "" {
			name = idp.ID
		}
		linked = LinkedOAuthIdentity{
			ProviderID:    ext.ProviderID,
			ProviderName:  name,
			ProviderKind:  idp.Kind,
			Issuer:        ext.Issuer,
			Subject:       ext.Subject,
			Email:         ext.Email,
			EmailVerified: ext.EmailVerified,
			CreatedAt:     ext.CreatedAt,
			CanUnlink:     accountCanUnlinkIdentity(rm, hasPassword, idpByID, exts, ext),
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      acc.ID,
			ActorName:    acc.DisplayName,
			ScopeID:      rm.RootScopeID,
			ResourceType: "external_identity",
			ResourceID:   idp.ID + ":" + pending.Profile.Subject,
			Action:       "auth.oauth.link",
			Target:       idp.ID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		})
	})
	if err != nil {
		return LinkedOAuthIdentity{}, err
	}
	return linked, nil
}

// UnlinkOAuthIdentity removes principal's linked OAuth identity for providerID, refusing to remove
// the account's last remaining usable sign-in method.
func (s *AuthService) UnlinkOAuthIdentity(ctx context.Context, principal domainid.Principal, providerID string) error {
	if err := requireInteractiveHumanPrincipal(principal); err != nil {
		return err
	}
	providerID = strings.ToLower(strings.TrimSpace(providerID))
	if providerID == "" {
		return domain.ErrNotFound
	}
	rm, err := s.realms.Get(ctx, principal.RealmID)
	if err != nil {
		return err
	}
	if !rm.Enabled {
		return ErrRealmDisabled
	}

	now := s.now().UTC()
	_, err = s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		acc, err := s.verifyLiveHumanSession(ctx, tx, rm.ID, principal, now)
		if err != nil {
			return err
		}
		allIdPs, err := tx.ListIdentityProviders(ctx, rm.ID)
		if err != nil {
			return err
		}
		idpByID := make(map[string]domainid.IdentityProvider, len(allIdPs))
		for _, p := range allIdPs {
			idpByID[p.ID] = p
		}
		if idp, ok := idpByID[providerID]; ok && idp.Kind == domainid.IdPKindLDAP {
			return domain.ErrNotFound
		}
		exts, err := tx.ListExternalIdentitiesByAccount(ctx, rm.ID, acc.ID)
		if err != nil {
			return err
		}
		var target domainid.ExternalIdentity
		found := false
		for _, ext := range exts {
			if ext.ProviderID == providerID {
				target = ext
				found = true
				break
			}
		}
		if !found {
			return domain.ErrNotFound
		}
		hasPassword, err := accountHasActivePassword(ctx, tx, rm.ID, acc.ID)
		if err != nil {
			return err
		}
		if !accountCanUnlinkIdentity(rm, hasPassword, idpByID, exts, target) {
			return ErrCannotUnlinkLastAuthMethod
		}
		if err := tx.DeleteExternalIdentity(ctx, rm.ID, acc.ID, target.ProviderID, target.Issuer, target.Subject); err != nil {
			return err
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      acc.ID,
			ActorName:    acc.DisplayName,
			ScopeID:      rm.RootScopeID,
			ResourceType: "external_identity",
			ResourceID:   target.ProviderID + ":" + target.Subject,
			Action:       "auth.oauth.unlink",
			Target:       target.ProviderID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		})
	})
	return err
}

func requireInteractiveHumanPrincipal(principal domainid.Principal) error {
	if principal.RealmID == "" || principal.AccountID == "" || principal.SessionID == "" || principal.Ceiling != nil {
		return ErrUnauthorized
	}
	if principal.Kind != "" && principal.Kind != domainid.AccountKindHuman {
		return ErrForbidden
	}
	if principal.CredentialKind != "" && principal.CredentialKind != domainid.AuthenticatedSession {
		return ErrForbidden
	}
	return nil
}

func (s *AuthService) verifyLiveHumanSession(ctx context.Context, st storage.Store, realmID string, principal domainid.Principal, now time.Time) (domainid.Account, error) {
	acc, err := st.GetAccount(ctx, realmID, principal.AccountID)
	if err != nil {
		return domainid.Account{}, ErrUnauthorized
	}
	if acc.Kind != domainid.AccountKindHuman {
		return domainid.Account{}, ErrForbidden
	}
	if availErr := accountAvailable(acc, now); availErr != nil {
		return domainid.Account{}, availErr
	}
	sess, err := st.GetSession(ctx, realmID, principal.SessionID)
	if err != nil || sess.AccountID != acc.ID || sess.RevokedAt != nil || !now.Before(sess.ExpiresAt) {
		return domainid.Account{}, ErrUnauthorized
	}
	return acc, nil
}

func ensureExternalIdentityBindable(ctx context.Context, st storage.Store, realmID, accountID, providerID, issuer, subject string) error {
	ext, err := st.GetExternalIdentity(ctx, realmID, providerID, issuer, subject)
	if err == nil {
		if ext.AccountID != accountID {
			return ErrOAuthIdentityAlreadyLinked
		}
	} else if !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	existing, err := st.ListExternalIdentitiesByAccount(ctx, realmID, accountID)
	if err != nil {
		return err
	}
	for _, cur := range existing {
		if cur.ProviderID == providerID && (cur.Issuer != issuer || cur.Subject != subject) {
			return ErrOAuthProviderAlreadyLinked
		}
	}
	return nil
}

func accountHasActivePassword(ctx context.Context, st storage.Store, realmID, accountID string) (bool, error) {
	creds, err := st.ListCredentials(ctx, realmID, accountID, domainid.CredentialTypePassword)
	if err != nil {
		return false, err
	}
	for _, c := range creds {
		if c.RevokedAt == nil && c.SecretHash != "" {
			return true, nil
		}
	}
	return false, nil
}

func accountCanUnlinkIdentity(
	rm domainid.Realm,
	hasPassword bool,
	idpByID map[string]domainid.IdentityProvider,
	exts []domainid.ExternalIdentity,
	target domainid.ExternalIdentity,
) bool {
	if rm.AuthPolicy.PasswordLoginEnabled && hasPassword {
		return true
	}
	for _, other := range exts {
		if other.ProviderID == target.ProviderID && other.Issuer == target.Issuer && other.Subject == target.Subject {
			continue
		}
		idp, ok := idpByID[other.ProviderID]
		if !ok || !idp.Enabled {
			continue
		}
		if idp.Kind == domainid.IdPKindLDAP {
			if rm.AuthPolicy.PasswordLoginEnabled {
				return true
			}
			continue
		}
		if isOAuthIdPKind(idp.Kind) {
			return true
		}
	}
	return false
}

func (s *AuthService) putOAuthEphemeral(ctx context.Context, namespace, prefix, realmID string, v any, ttl time.Duration) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	raw, digest, err := s.tokens.Issue(prefix, password.Domain("oauth", namespace, realmID))
	if err != nil {
		return "", err
	}
	if err := s.ephemeral.Set(ctx, namespace, digest, b, ttl); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *AuthService) takeOAuthEphemeral(ctx context.Context, namespace, prefix, realmID, raw string, out any) error {
	digest, err := s.tokens.Hash(prefix, password.Domain("oauth", namespace, realmID), strings.TrimSpace(raw))
	if err != nil {
		return ErrOAuthInvalidState
	}
	b, ok, err := s.ephemeral.GetAndDelete(ctx, namespace, digest)
	if err != nil {
		return err
	}
	if !ok || json.Unmarshal(b, out) != nil {
		return ErrOAuthInvalidState
	}
	return nil
}
