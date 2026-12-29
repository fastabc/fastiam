package iam

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

var avatarPresetPattern = regexp.MustCompile(`^preset:[a-zA-Z0-9_-]{1,64}$`)

// ProfilePatch only permits non-privileged account fields. Hosts validate
// avatar origins at the HTTP boundary.
type ProfilePatch struct {
	DisplayName *string `json:"display_name"`
	Username    *string `json:"username"`
	AvatarURL   *string `json:"avatar_url"`
}

func (s *AuthService) UpdateProfile(ctx context.Context, p domainid.Principal, patch ProfilePatch) (domainid.Account, error) {
	var acc domainid.Account
	if patch.DisplayName == nil && patch.Username == nil && patch.AvatarURL == nil {
		return acc, domain.ErrInvalid
	}
	_, err := s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		rm, err := tx.GetRealm(ctx, p.RealmID)
		if err != nil {
			return err
		}
		account, err := tx.GetAccount(ctx, p.RealmID, p.AccountID)
		if err != nil {
			return err
		}
		if _, err := lockAccountForLoginOnTx(ctx, tx, rm.ID, account); err != nil {
			return err
		}
		now := s.now().UTC()
		acc, _, err = s.verifyActiveHumanSession(ctx, tx, rm, p, now)
		if err != nil {
			return err
		}
		if patch.DisplayName != nil {
			acc.DisplayName = strings.TrimSpace(*patch.DisplayName)
			if acc.DisplayName == "" || len(acc.DisplayName) > 255 {
				return domain.ErrInvalid
			}
		}
		if patch.Username != nil {
			if !rm.AuthPolicy.AllowProfileUsername {
				return ErrForbidden
			}
			acc.Username = strings.ToLower(strings.TrimSpace(*patch.Username))
			if acc.Username != "" && !usernamePattern.MatchString(acc.Username) {
				return domain.ErrInvalid
			}
		}
		if patch.AvatarURL != nil {
			rawAvatar := strings.TrimSpace(*patch.AvatarURL)
			if rawAvatar != "" && !avatarPresetPattern.MatchString(rawAvatar) {
				u, uerr := url.Parse(rawAvatar)
				if uerr != nil || len(rawAvatar) > 512 || u.Hostname() == "" || u.User != nil || strings.Contains(rawAvatar, "\\") || (u.Scheme != "https" && u.Scheme != "http") {
					return domain.ErrInvalid
				}
			}
			acc.AvatarURL = rawAvatar
		}
		acc.UpdatedAt = now
		if err := tx.UpdateAccount(ctx, acc); err != nil {
			return err
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID: rm.ID, ScopeID: rm.RootScopeID, ActorID: p.AccountID, ActorName: p.DisplayName,
			ResourceType: "account", ResourceID: acc.ID, Target: acc.ID, Action: domainaudit.ActionAccountUpdateProfile, Result: domainaudit.OutcomeSuccess, OccurredAt: now,
		})
	})
	if err != nil {
		return domainid.Account{}, err
	}
	return acc, nil
}

// ChangePassword lets an authenticated human session change its own password after verifying currentPassword.
func (s *AuthService) ChangePassword(ctx context.Context, principal domainid.Principal, currentPassword, newPassword string) error {
	return s.changePassword(ctx, principal, currentPassword, newPassword, nil)
}

// ChangePasswordAndRotateSession revokes all old tokens and returns a replacement
// for the calling session, retaining its binding, client and absolute expiry.
func (s *AuthService) ChangePasswordAndRotateSession(ctx context.Context, principal domainid.Principal, currentPassword, newPassword string) (SessionResult, error) {
	var result SessionResult
	if err := s.changePassword(ctx, principal, currentPassword, newPassword, &result); err != nil {
		return SessionResult{}, err
	}
	return result, nil
}

func (s *AuthService) changePassword(ctx context.Context, principal domainid.Principal, currentPassword, newPassword string, rotate *SessionResult) error {
	if principal.RealmID == "" || principal.AccountID == "" || principal.SessionID == "" || principal.Ceiling != nil {
		return ErrUnauthorized
	}
	rm, err := s.realms.Get(ctx, principal.RealmID)
	if err != nil {
		return err
	}
	if !rm.Enabled {
		return ErrRealmDisabled
	}
	if !rm.AuthPolicy.PasswordLoginEnabled {
		return ErrLocalPasswordDisabled
	}
	now := s.now().UTC()
	acc, _, err := s.verifyActiveHumanSession(ctx, s.store, rm, principal, now)
	if err != nil {
		return err
	}
	rateKey := fmt.Sprintf("chgpwd:%s:%s", rm.ID, acc.ID)
	if s.loginRateLimit > 0 && s.limiter != nil {
		allowed, resetAt, err := s.limiter.Take(ctx, rateKey, s.loginRateLimit, s.loginRateWindow)
		if err != nil {
			return err
		}
		if !allowed {
			return RateLimitError{Retry: resetAt}
		}
	}
	if err := s.validateRealmPassword(rm, newPassword); err != nil {
		return err
	}
	// Verify current password outside write lock first.
	creds, err := s.store.ListCredentials(ctx, rm.ID, principal.AccountID, domainid.CredentialTypePassword)
	if err != nil {
		return err
	}
	var matchedHash string
	for _, c := range creds {
		if c.RevokedAt == nil && s.hasher.Verify(currentPassword, c.SecretHash) {
			matchedHash = c.SecretHash
			break
		}
	}
	if matchedHash == "" {
		meta := domain.RequestMetaFrom(ctx)
		var existingHash string
		for _, c := range creds {
			if c.RevokedAt == nil && c.SecretHash != "" {
				existingHash = c.SecretHash
				break
			}
		}
		return s.recordPasswordFailureAndLockout(ctx, rm, acc, existingHash, acc.Email, meta.IP, meta.UserAgent, "change_password", "invalid_password", ErrInvalidCredentials, now)
	}
	pwHash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return err
	}
	_, err = s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		current, err := tx.GetRealm(ctx, rm.ID)
		if err != nil {
			return err
		}
		if !current.Enabled {
			return ErrRealmDisabled
		}
		if !current.AuthPolicy.PasswordLoginEnabled {
			return ErrLocalPasswordDisabled
		}
		if err := s.validateRealmPassword(current, newPassword); err != nil {
			return err
		}
		if _, err := lockAccountForLoginOnTx(ctx, tx, current.ID, acc); err != nil {
			return err
		}
		account, sess, err := s.verifyActiveHumanSession(ctx, tx, current, principal, s.now().UTC())
		if err != nil {
			return err
		}
		if !s.passwordHashUnchanged(ctx, tx, current.ID, account.ID, matchedHash) {
			return ErrInvalidCredentials
		}
		if err := s.applyPasswordChangeOnTx(ctx, tx, current, account.ID, account.ID, pwHash, domainaudit.ActionAuthChangePassword); err != nil {
			return err
		}
		if rotate == nil {
			return nil
		}
		sess.ID, err = cryptox.RandomID("sess")
		if err != nil {
			return err
		}
		token, hash, err := s.tokens.Issue(s.tokenPolicy.SessionPrefix(current.ID), s.tokenPolicy.SessionDomain(current.ID))
		if err != nil {
			return err
		}
		sess.TokenHash = hash
		sess.CreatedAt = s.now().UTC()
		sess.LastSeenAt = nil
		if err := tx.CreateSession(ctx, sess); err != nil {
			return err
		}
		sess.TokenHash = ""
		rotate.AuthResult = domainid.AuthResult{Token: token, Account: account, Session: sess}
		rotate.Cookie = s.BuildSessionCookieForContext(ctx, current, token, sess.ExpiresAt, domain.RequestMetaFrom(ctx).HTTPS)
		return nil
	})
	if err == nil && s.limiter != nil {
		_ = s.limiter.Reset(ctx, rateKey)
	}
	return err
}
