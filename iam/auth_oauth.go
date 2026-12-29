package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/oauth2"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

const (
	oauthStatePrefix     = "oauthstate_"
	oauthExchangePrefix  = "oauthexchange_"
	oauthLinkPrefix      = "oauthlink_"
	oauthMFAChallengeTTL = 3 * time.Minute
	oauthMFAMaxAttempts  = 5
)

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

type oauthPendingEntry struct {
	RealmID     string                 `json:"realm_id"`
	ProviderID  string                 `json:"provider_id"`
	Fingerprint string                 `json:"fingerprint"`
	AccountID   string                 `json:"account_id"`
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
	if err := oauth2.ValidateRedirectURL(resolvedRedirect, oauth2.WithURLAllowPrivateIPs(s.allowPrivateOAuthIPs)); err != nil {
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
// persisted into the "oauthmfa" namespace with a 3-minute TTL (TokenPolicy.OAuthMFAPrefix) and an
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
		chalToken, err := s.putOAuthEphemeral(ctx, "oauthmfa", s.tokenPolicy.OAuthMFAPrefix, rm.ID, chalEntry, oauthMFAChallengeTTL)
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
	digest, err := s.tokens.Hash(s.tokenPolicy.OAuthMFAPrefix, cryptox.Domain("oauth", "oauthmfa", rm.ID), challengeToken)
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

	var recoveryCredID string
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
			matchedID, rErr := s.matchRecoveryCode(ctx, s.store, rm, acc, code)
			if rErr != nil {
				s.reputOAuthMFAChallenge(ctx, digest, entry, now)
				return SessionResult{}, oauth2.ExternalProfile{}, rErr
			}
			if matchedID == "" {
				return failAttempt("invalid_totp", ErrInvalidTOTP)
			}
			recoveryCredID = matchedID
		}
	}

	res, err := s.issueSessionTxWithRehash(ctx, rm, acc, "", nil, activeTOTP.SecretHash, recoveryCredID, "", ip, userAgent, method, https, now)
	if err != nil {
		return SessionResult{}, oauth2.ExternalProfile{}, err
	}
	if s.limiter != nil {
		_ = s.limiter.Reset(ctx, rateKey)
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
	if s.loginRateLimit > 0 && s.limiter != nil {
		rateKey := fmt.Sprintf("oauthlink_confirm:%s:%s", rm.ID, principal.AccountID)
		allowed, resetAt, err := s.limiter.Take(ctx, rateKey, s.loginRateLimit, s.loginRateWindow)
		if err != nil {
			return err
		}
		if !allowed {
			return RateLimitError{Retry: resetAt}
		}
	}
	// Perform slow password verification and TOTP check outside the DB write transaction
	// so global locks are not held during hashing and tx retries never burn a valid TOTP step.
	acc, _, err := s.verifyActiveHumanSession(ctx, s.store, rm, principal, now)
	if err != nil {
		return ErrUnauthorized
	}
	if !strings.EqualFold(acc.Email, pending.Profile.Email) {
		return ErrUnauthorized
	}
	pwCreds, err := s.store.ListCredentials(ctx, rm.ID, acc.ID, domainid.CredentialTypePassword)
	if err != nil {
		return err
	}
	var matchedPWHash string
	for _, c := range pwCreds {
		if c.RevokedAt == nil && s.hasher.Verify(currentPassword, c.SecretHash) {
			matchedPWHash = c.SecretHash
			break
		}
	}
	if matchedPWHash == "" {
		return ErrUnauthorized
	}
	var totpHash string
	if activeTOTP, hasTOTP, err := s.activeTOTPCredential(ctx, s.store, rm.ID, acc.ID); err != nil {
		return err
	} else if hasTOTP && rm.AuthPolicy.MFAMode != domainid.MFAModeOff {
		totpHash = activeTOTP.SecretHash
		ok, err := s.verifyTOTPCredentialWithReplay(ctx, rm.ID, acc.ID, totpHash, totpCode, now)
		if err != nil {
			return err
		}
		if !ok {
			return ErrUnauthorized
		}
	}
	err = s.withAuditTx(ctx, func(tx storage.Store) error {
		rm, err := tx.GetRealm(ctx, principal.RealmID)
		if err != nil {
			return err
		}
		if !rm.AuthPolicy.PasswordLoginEnabled {
			return ErrUnauthorized
		}
		now := s.now().UTC()
		txAcc, _, err := s.verifyActiveHumanSession(ctx, tx, rm, principal, now)
		if err != nil {
			return ErrUnauthorized
		}
		if !strings.EqualFold(txAcc.Email, pending.Profile.Email) {
			return ErrUnauthorized
		}
		if !s.passwordHashUnchanged(ctx, tx, rm.ID, txAcc.ID, matchedPWHash) {
			return ErrUnauthorized
		}
		// An empty proof must still match an unenrolled account when MFA is enabled.
		if rm.AuthPolicy.MFAMode != domainid.MFAModeOff && !s.totpHashUnchanged(ctx, tx, rm.ID, txAcc.ID, totpHash) {
			return ErrUnauthorized
		}
		if err := ensureExternalIdentityBindable(ctx, tx, rm.ID, txAcc.ID, pending.ProviderID, pending.Profile.Issuer, pending.Profile.Subject); err != nil {
			return err
		}
		if err := tx.UpsertExternalIdentity(ctx, domainid.ExternalIdentity{
			RealmID:       rm.ID,
			ProviderID:    pending.ProviderID,
			Issuer:        pending.Profile.Issuer,
			Subject:       pending.Profile.Subject,
			AccountID:     txAcc.ID,
			Email:         pending.Profile.Email,
			EmailVerified: pending.Profile.EmailVerified,
			CreatedAt:     now,
		}); err != nil {
			return err
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      txAcc.ID,
			ActorName:    txAcc.DisplayName,
			ScopeID:      rm.RootScopeID,
			ResourceType: "external_identity",
			ResourceID:   pending.ProviderID + ":" + pending.Profile.Subject,
			Action:       domainaudit.ActionOAuthLink,
			Target:       pending.ProviderID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		})
	})
	return err
}

func (s *AuthService) putOAuthEphemeral(ctx context.Context, namespace, prefix, realmID string, v any, ttl time.Duration) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	raw, digest, err := s.tokens.Issue(prefix, cryptox.Domain("oauth", namespace, realmID))
	if err != nil {
		return "", err
	}
	if err := s.ephemeral.Set(ctx, namespace, digest, b, ttl); err != nil {
		return "", err
	}
	return raw, nil
}

func (s *AuthService) takeOAuthEphemeral(ctx context.Context, namespace, prefix, realmID, raw string, out any) error {
	digest, err := s.tokens.Hash(prefix, cryptox.Domain("oauth", namespace, realmID), strings.TrimSpace(raw))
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
