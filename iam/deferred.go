package iam

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// VerifyDeferredCredentialOnStore reloads the authority behind a server-persisted
// credential reference without trusting previously injected Principals or touching last-seen state.
func (s *AuthService) VerifyDeferredCredentialOnStore(ctx context.Context, st storage.Store, old domainid.Principal, audience string) (domainid.Principal, error) {
	if old.RealmID == "" || old.AccountID == "" || old.CredentialID == "" {
		return domainid.Principal{}, ErrUnauthorized
	}
	if old.CredentialKind == domainid.AuthenticatedClientCredentials {
		p, err := s.verifyMachineCredential(ctx, st, old.RealmID, old.CredentialID, audience)
		if err != nil || p.AccountID != old.AccountID || p.ClientID != old.ClientID || !sameCeiling(p.Ceiling, old.Ceiling) {
			return domainid.Principal{}, ErrUnauthorized
		}
		return p, nil
	}
	rm, err := st.GetRealm(ctx, old.RealmID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && !rm.Enabled) {
		return domainid.Principal{}, ErrUnauthorized
	}
	if err != nil {
		return domainid.Principal{}, err
	}
	acc, err := st.GetAccount(ctx, rm.ID, old.AccountID)
	now := s.now().UTC()
	if errors.Is(err, domain.ErrNotFound) || (err == nil && accountAvailable(acc, now) != nil) {
		return domainid.Principal{}, ErrUnauthorized
	}
	if err != nil {
		return domainid.Principal{}, err
	}
	p := domainid.Principal{
		Kind: acc.Kind, RealmID: acc.RealmID, AccountID: acc.ID, DisplayName: acc.DisplayName,
		Username: acc.Username, Email: acc.Email, AvatarURL: acc.AvatarURL, CredentialKind: old.CredentialKind, CredentialID: old.CredentialID,
	}
	switch old.CredentialKind {
	case domainid.AuthenticatedSession:
		sess, err := st.GetSession(ctx, rm.ID, old.CredentialID)
		if errors.Is(err, domain.ErrNotFound) {
			return domainid.Principal{}, ErrUnauthorized
		}
		if err != nil {
			return domainid.Principal{}, err
		}
		defaultBinding := DefaultSessionBindingResolver{}.BindingKey(ctx)
		binding := cmp.Or(sess.BindingKey, defaultBinding)
		wantBinding := resolveBindingKey(ctx, s.sessionBinding)
		if sess.ID != old.SessionID || sess.AccountID != old.AccountID || sess.ClientID != old.ClientID ||
			sess.RevokedAt != nil || !now.Before(sess.ExpiresAt) || binding != old.BindingKey || binding != wantBinding {
			return domainid.Principal{}, ErrUnauthorized
		}
		if rm.SessionPolicy.IdleTimeoutSeconds > 0 {
			last := sess.CreatedAt
			if sess.LastSeenAt != nil && sess.LastSeenAt.After(last) {
				last = *sess.LastSeenAt
			}
			if !now.Before(last.Add(time.Duration(rm.SessionPolicy.IdleTimeoutSeconds) * time.Second)) {
				return domainid.Principal{}, ErrUnauthorized
			}
		}
		p.SessionID, p.ClientID, p.BindingKey = sess.ID, sess.ClientID, binding
	case domainid.AuthenticatedPAT, domainid.AuthenticatedServiceKey:
		cred, err := st.GetCredential(ctx, rm.ID, old.CredentialID)
		if errors.Is(err, domain.ErrNotFound) {
			return domainid.Principal{}, ErrUnauthorized
		}
		if err != nil {
			return domainid.Principal{}, err
		}
		if cred.AccountID != old.AccountID || cred.Type != domainid.CredentialType(old.CredentialKind) || cred.SecretHash == "" ||
			cred.RevokedAt != nil || (cred.ExpiresAt != nil && !now.Before(*cred.ExpiresAt)) {
			return domainid.Principal{}, ErrUnauthorized
		}
		if cred.ScopeID != "" || len(cred.Permissions) > 0 {
			p.Ceiling = &domainid.CredentialCeiling{OwnerID: acc.ID, ScopeID: cred.ScopeID, Permissions: slices.Clone(cred.Permissions)}
		}
		if !sameCeiling(p.Ceiling, old.Ceiling) {
			return domainid.Principal{}, ErrUnauthorized
		}
	default:
		return domainid.Principal{}, ErrUnauthorized
	}
	return p, nil
}

func sameCeiling(current, original *domainid.CredentialCeiling) bool {
	if current == nil || original == nil {
		return current == nil && original == nil
	}
	return current.OwnerID == original.OwnerID && current.ScopeID == original.ScopeID &&
		current.ExactScope == original.ExactScope && slices.Equal(current.Permissions, original.Permissions)
}
