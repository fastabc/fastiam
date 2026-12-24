package iam

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

const (
	oauthLinkStatePrefix    = "oauthlinkstate_"
	oauthLinkCompletePrefix = "oauthlinkdone_"
	oauthLinkCompleteTTL    = 2 * time.Minute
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

type oauthLinkPendingEntry struct {
	RealmID     string                 `json:"realm_id"`
	ProviderID  string                 `json:"provider_id"`
	Fingerprint string                 `json:"fingerprint"`
	AccountID   string                 `json:"account_id"`
	SessionID   string                 `json:"session_id"`
	Profile     oauth2.ExternalProfile `json:"profile"`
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
			Action:       domainaudit.ActionOAuthLink,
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
			Action:       domainaudit.ActionOAuthUnlink,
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
	if principal.Kind != domainid.AccountKindHuman || principal.CredentialKind != domainid.AuthenticatedSession {
		return ErrForbidden
	}
	return nil
}

func (s *AuthService) verifyLiveHumanSession(ctx context.Context, st storage.Store, realmID string, principal domainid.Principal, now time.Time) (domainid.Account, error) {
	rm, err := s.getRealmOnStore(ctx, st, realmID)
	if err != nil {
		return domainid.Account{}, err
	}
	acc, _, err := s.verifyActiveHumanSession(ctx, st, rm, principal, now)
	return acc, err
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
