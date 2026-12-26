package iam

import (
	"context"
	"errors"
	"strings"

	"github.com/fastabc/fastiam/authkit/ldap"
	"github.com/fastabc/fastiam/authkit/oauth2"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

// An idempotent duplicate must not advance the policy revision or emit an audit event.
var errExternalAccountProvisioned = errors.New("iam: external account already provisioned")

func (s *AuthService) lookupOrProvisionOAuthAccount(
	ctx context.Context,
	rm domainid.Realm,
	idp domainid.IdentityProvider,
	profile oauth2.ExternalProfile,
) (string, error) {
	ext, err := s.store.GetExternalIdentity(ctx, rm.ID, idp.ID, profile.Issuer, profile.Subject)
	if err == nil {
		return ext.AccountID, nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return "", err
	}

	if !idp.AutoRegister {
		if existing, err := s.store.GetAccountByEmail(ctx, rm.ID, profile.Email); err == nil {
			return existing.ID, ErrEmailLinkConfirmationRequired
		} else if !errors.Is(err, domain.ErrNotFound) {
			return "", err
		}
		return "", ErrOAuthUserNotFound
	}

	accID, err := cryptox.RandomID("acc")
	if err != nil {
		return "", err
	}
	email := profile.Email
	if !profile.EmailVerified {
		// Keep unverified addresses out of the local login / password recovery namespace.
		email = accID + "@" + idp.ID + ".oauth.invalid"
	}
	now := s.now().UTC()
	var existingID string
	_, err = s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		// Recheck after entering the serialized policy transaction; another
		// callback may have committed since the fast-path lookup.
		if ext, err := tx.GetExternalIdentity(ctx, rm.ID, idp.ID, profile.Issuer, profile.Subject); err == nil {
			existingID = ext.AccountID
			return errExternalAccountProvisioned
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		// Never auto-authenticate or auto-link an account by email alone.
		if existing, err := tx.GetAccountByEmail(ctx, rm.ID, profile.Email); err == nil {
			existingID = existing.ID
			return ErrEmailLinkConfirmationRequired
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		acc := domainid.Account{
			ID:          accID,
			RealmID:     rm.ID,
			Kind:        domainid.AccountKindHuman,
			Email:       email,
			DisplayName: profile.DisplayName,
			AvatarURL:   profile.AvatarURL,
			AdminState:  domainid.AccountAdminEnabled,
			CreatedAt:   now,
		}
		if err := tx.CreateAccount(ctx, acc); err != nil {
			return err
		}
		if err := tx.UpsertExternalIdentity(ctx, domainid.ExternalIdentity{
			RealmID:       rm.ID,
			ProviderID:    idp.ID,
			Issuer:        profile.Issuer,
			Subject:       profile.Subject,
			AccountID:     acc.ID,
			Email:         profile.Email,
			EmailVerified: profile.EmailVerified,
			CreatedAt:     now,
		}); err != nil {
			return err
		}
		for _, roleID := range idp.DefaultRoleIDs {
			if err := bindDefaultRoleOnTx(ctx, tx, rm, acc.ID, roleID, "oauth auto-provision ("+idp.ID+")", now); err != nil {
				return err
			}
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      acc.ID,
			ActorName:    acc.DisplayName,
			ScopeID:      rm.RootScopeID,
			ResourceType: "account",
			ResourceID:   acc.ID,
			Action:       domainaudit.ActionOAuthProvision,
			Target:       idp.ID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		})
	})
	if errors.Is(err, errExternalAccountProvisioned) {
		return existingID, nil
	}
	if errors.Is(err, ErrEmailLinkConfirmationRequired) {
		return existingID, err
	}
	if err != nil {
		return "", err
	}
	return accID, nil
}

func sanitizeEmailLocal(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "user"
	}
	if b.Len() > 64 {
		return b.String()[:64]
	}
	return b.String()
}

func emailMatchesAllowedDomain(email string, allowed []string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(email)), "@")
	if len(parts) != 2 || parts[1] == "" {
		return false
	}
	for _, dom := range allowed {
		if strings.EqualFold(strings.TrimSpace(dom), parts[1]) {
			return true
		}
	}
	return false
}

func (s *AuthService) tryLDAPFallback(ctx context.Context, rm domainid.Realm, identifier, rawPassword string) (domainid.Account, bool, error) {
	idps, err := s.store.ListIdentityProviders(ctx, rm.ID)
	if err != nil {
		return domainid.Account{}, false, err
	}
	var lastErr error
	for _, idp := range idps {
		if !idp.Enabled || idp.Kind != domainid.IdPKindLDAP {
			continue
		}
		cfg, err := s.idps.DecryptLDAPConfig(idp)
		if err != nil {
			lastErr = err
			continue
		}
		cfg.AllowLoopback = s.allowLoopbackLDAP
		userInfo, err := ldap.Authenticate(ctx, cfg, identifier, rawPassword)
		if err != nil {
			lastErr = err
			continue
		}
		acc, err := s.resolveOrProvisionLDAPAccount(ctx, rm, idp, cfg.Issuer(), userInfo)
		if err != nil {
			return domainid.Account{}, false, err
		}
		return acc, true, nil
	}
	return domainid.Account{}, false, lastErr
}

func (s *AuthService) resolveOrProvisionLDAPAccount(
	ctx context.Context,
	rm domainid.Realm,
	idp domainid.IdentityProvider,
	issuer string,
	info ldap.UserInfo,
) (domainid.Account, error) {
	if strings.TrimSpace(info.Subject) == "" {
		return domainid.Account{}, ErrInvalidCredentials
	}
	ext, err := s.store.GetExternalIdentity(ctx, rm.ID, idp.ID, issuer, info.Subject)
	if err == nil {
		return s.ldapLinkedAccount(ctx, rm.ID, ext.AccountID)
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return domainid.Account{}, err
	}

	email := strings.ToLower(strings.TrimSpace(info.Email))
	if !idp.AutoRegister || !strings.Contains(email, "@") {
		return domainid.Account{}, ErrInvalidCredentials
	}

	accID, err := cryptox.RandomID("acc")
	if err != nil {
		return domainid.Account{}, err
	}
	now := s.now().UTC()
	displayName := strings.TrimSpace(info.Name)
	if displayName == "" {
		displayName, _, _ = strings.Cut(email, "@")
	}
	acc := domainid.Account{
		ID:          accID,
		RealmID:     rm.ID,
		Kind:        domainid.AccountKindHuman,
		Email:       email,
		DisplayName: displayName,
		AdminState:  domainid.AccountAdminEnabled,
		CreatedAt:   now,
	}

	var existingID string
	_, err = s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		if ext, err := tx.GetExternalIdentity(ctx, rm.ID, idp.ID, issuer, info.Subject); err == nil {
			existingID = ext.AccountID
			return errExternalAccountProvisioned
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		// Never auto-hijack an unbound local account that already owns this email.
		if _, err := tx.GetAccountByEmail(ctx, rm.ID, email); err == nil {
			return ErrInvalidCredentials
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		if err := tx.CreateAccount(ctx, acc); err != nil {
			return err
		}
		if err := tx.UpsertExternalIdentity(ctx, domainid.ExternalIdentity{
			RealmID:       rm.ID,
			ProviderID:    idp.ID,
			Issuer:        issuer,
			Subject:       info.Subject,
			AccountID:     acc.ID,
			Email:         email,
			EmailVerified: true,
			CreatedAt:     now,
		}); err != nil {
			return err
		}
		for _, roleID := range idp.DefaultRoleIDs {
			if err := bindDefaultRoleOnTx(ctx, tx, rm, acc.ID, roleID, "ldap auto-provision ("+idp.ID+")", now); err != nil {
				return err
			}
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      acc.ID,
			ActorName:    acc.DisplayName,
			ScopeID:      rm.RootScopeID,
			ResourceType: "account",
			ResourceID:   acc.ID,
			Action:       domainaudit.ActionLDAPProvision,
			Target:       acc.ID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		})
	})
	if errors.Is(err, errExternalAccountProvisioned) {
		return s.ldapLinkedAccount(ctx, rm.ID, existingID)
	}
	if err != nil {
		return domainid.Account{}, err
	}
	return s.store.GetAccount(ctx, rm.ID, acc.ID)
}

func (s *AuthService) ldapLinkedAccount(ctx context.Context, realmID, accountID string) (domainid.Account, error) {
	acc, err := s.store.GetAccount(ctx, realmID, accountID)
	if err != nil || acc.Kind != domainid.AccountKindHuman {
		return domainid.Account{}, ErrInvalidCredentials
	}
	return acc, nil
}
