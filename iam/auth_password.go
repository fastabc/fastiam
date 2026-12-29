package iam

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/ldap"
	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/netx"
)

// Login authenticates an account in in.RealmID using local password (or enabled LDAP fallback),
// enforces brute-force lockout and TOTP MFA, records LoginEvents, and issues a realm-isolated session.
func (s *AuthService) Login(ctx context.Context, in domainid.LoginInput) (SessionResult, error) {
	rm, err := s.realms.Get(ctx, in.RealmID)
	if err != nil {
		return SessionResult{}, err
	}
	if !rm.Enabled {
		return SessionResult{}, ErrRealmDisabled
	}
	if !rm.AuthPolicy.PasswordLoginEnabled {
		return SessionResult{}, ErrLocalPasswordDisabled
	}

	meta := domain.RequestMetaFrom(ctx)
	var ip string
	if addr, err := netx.ParseRemoteAddr(in.IP); err == nil {
		ip = addr.String()
	}
	if ip == "" {
		ip = meta.IP
	}
	ua := in.UserAgent
	if ua == "" {
		ua = meta.UserAgent
	}
	https := in.HTTPS || meta.HTTPS
	ident := strings.TrimSpace(in.Identifier)
	normIdent := strings.ToLower(ident)

	if ident == "" || in.Password == "" {
		_ = s.recordSimpleLoginFailure(ctx, rm.ID, "", ident, ip, ua, "password", "invalid_credentials")
		return SessionResult{}, ErrInvalidCredentials
	}

	rateKey := fmt.Sprintf("login:%s:%s:%s", rm.ID, ip, normIdent)
	if s.loginRateLimit > 0 && s.limiter != nil {
		allowed, resetAt, err := s.limiter.Take(ctx, rateKey, s.loginRateLimit, s.loginRateWindow)
		if err != nil {
			return SessionResult{}, err
		}
		if !allowed {
			_ = s.recordSimpleLoginFailure(ctx, rm.ID, "", ident, ip, ua, "password", "rate_limited")
			return SessionResult{}, RateLimitError{Retry: resetAt}
		}
	}

	now := s.now().UTC()
	acc, found, err := s.lookupAccountByIdentifier(ctx, rm.ID, ident)
	if err != nil {
		return SessionResult{}, err
	}

	var pwCred domainid.Credential
	hasPasswordCred := false
	if found {
		creds, err := s.store.ListCredentials(ctx, rm.ID, acc.ID, domainid.CredentialTypePassword)
		if err != nil {
			return SessionResult{}, err
		}
		for _, c := range creds {
			if c.RevokedAt == nil && c.SecretHash != "" {
				pwCred = c
				hasPasswordCred = true
				break
			}
		}
	}

	if !found || !hasPasswordCred {
		// Attempt LDAP fallback if this Realm has any enabled LDAP IdP.
		ldapAcc, ok, ldapErr := s.tryLDAPFallback(ctx, rm, ident, in.Password)
		if ok {
			acc = ldapAcc
			if availErr := accountAvailable(acc, now); availErr != nil {
				_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, ident, ip, ua, "ldap", failureReasonForAvailability(availErr))
				return SessionResult{}, availErr
			}
			totpHash, recoveryCredID, err := s.verifyAccountMFAOnLogin(ctx, rm, acc, "", in.TOTPCode, ident, ip, ua, "ldap", now)
			if err != nil {
				return SessionResult{}, err
			}
			res, err := s.issueSessionTxWithRehash(ctx, rm, acc, "", nil, totpHash, recoveryCredID, "", ip, ua, "ldap", https, now)
			if err == nil && s.limiter != nil {
				_ = s.limiter.Reset(ctx, rateKey)
			}
			return res, err
		}
		if ldapErr != nil {
			if errors.Is(ldapErr, ErrInvalidCredentials) || errors.Is(ldapErr, ldap.ErrInvalidCredentials) ||
				errors.Is(ldapErr, ldap.ErrUserNotFound) || errors.Is(ldapErr, ldap.ErrAmbiguousUser) {
				_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, ident, ip, ua, "ldap", "invalid_credentials")
				return SessionResult{}, ErrInvalidCredentials
			}
			return SessionResult{}, ldapErr
		}
		_ = s.hasher.Verify(in.Password, s.dummyPasswordHash)
		_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, ident, ip, ua, "password", "invalid_credentials")
		return SessionResult{}, ErrInvalidCredentials
	}

	if availErr := accountAvailable(acc, now); availErr != nil {
		_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, ident, ip, ua, "password", failureReasonForAvailability(availErr))
		return SessionResult{}, availErr
	}

	if !s.hasher.Verify(in.Password, pwCred.SecretHash) {
		return SessionResult{}, s.recordPasswordFailureAndLockout(ctx, rm, acc, pwCred.SecretHash, ident, ip, ua, "password", "invalid_password", ErrInvalidCredentials, now)
	}

	totpHash, recoveryCredID, err := s.verifyAccountMFAOnLogin(ctx, rm, acc, pwCred.SecretHash, in.TOTPCode, ident, ip, ua, "password", now)
	if err != nil {
		return SessionResult{}, err
	}

	var rehashCred *domainid.Credential
	if reh, ok := s.hasher.(interface{ ShouldRehashOnLogin(string) bool }); ok && reh.ShouldRehashOnLogin(pwCred.SecretHash) {
		if upgraded, herr := s.hasher.Hash(in.Password); herr == nil {
			updated := pwCred
			updated.SecretHash = upgraded
			rehashCred = &updated
		}
	}

	res, err := s.issueSessionTxWithRehash(ctx, rm, acc, pwCred.SecretHash, rehashCred, totpHash, recoveryCredID, "", ip, ua, "password", https, now)
	if err != nil {
		return SessionResult{}, err
	}
	if s.limiter != nil {
		_ = s.limiter.Reset(ctx, rateKey)
	}
	return res, nil
}

func (s *AuthService) lookupAccountByIdentifier(ctx context.Context, realmID, identifier string) (domainid.Account, bool, error) {
	ident := strings.TrimSpace(identifier)
	if ident == "" {
		return domainid.Account{}, false, nil
	}
	if strings.Contains(ident, "@") {
		acc, err := s.store.GetAccountByEmail(ctx, realmID, ident)
		if err == nil {
			return acc, true, nil
		}
		if !errors.Is(err, domain.ErrNotFound) {
			return domainid.Account{}, false, err
		}
		acc, err = s.store.GetAccountByUsername(ctx, realmID, ident)
		if err == nil {
			return acc, true, nil
		}
		if errors.Is(err, domain.ErrNotFound) {
			return domainid.Account{}, false, nil
		}
		return domainid.Account{}, false, err
	}
	acc, err := s.store.GetAccountByUsername(ctx, realmID, ident)
	if err == nil {
		return acc, true, nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return domainid.Account{}, false, err
	}
	acc, err = s.store.GetAccountByEmail(ctx, realmID, ident)
	if err == nil {
		return acc, true, nil
	}
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Account{}, false, nil
	}
	return domainid.Account{}, false, err
}

func (s *AuthService) recordPasswordFailureAndLockout(
	ctx context.Context,
	rm domainid.Realm,
	acc domainid.Account,
	expectedPWHash string,
	identifier, ip, ua, method, reason string,
	outcome error,
	now time.Time,
) error {
	pol := toAuthkitPasswordPolicy(rm.AuthPolicy.PasswordPolicy).Normalized()
	finalOutcome := outcome
	err := s.store.WithTx(ctx, func(tx storage.Store) error {
		attemptOutcome := outcome
		attemptReason := reason
		if acc.ID != "" && pol.MaxFailedAttempts > 0 && (attemptReason == "invalid_password" || attemptReason == "invalid_totp") {
			current, err := lockAccountForLoginOnTx(ctx, tx, rm.ID, acc)
			if err != nil {
				return err
			}
			if avail := accountAvailable(current, now); avail != nil {
				attemptOutcome = avail
			} else if s.passwordHashUnchanged(ctx, tx, rm.ID, current.ID, expectedPWHash) {
				count := current.FailedLoginAttempts
				window := pol.LockDuration()
				if current.LastLoginFailureAt == nil || !now.Before(current.LastLoginFailureAt.Add(window)) ||
					(current.LockedUntil != nil && !now.Before(*current.LockedUntil)) {
					count = 0
				}
				count++
				var lockUntil *time.Time
				if count >= pol.MaxFailedAttempts {
					t := now.Add(window)
					lockUntil = &t
					attemptOutcome = ErrAccountLocked
					attemptReason = "locked_account"
				}
				// Brute-force lockout updates only login attempt metadata, never admin_state.
				if err := tx.SetAccountLoginAttempts(ctx, rm.ID, current.ID, count, &now, lockUntil); err != nil {
					return err
				}
			}
		}
		if err := s.audit.AppendLoginEventOnTx(ctx, tx, domainaudit.LoginEventInput{
			RealmID:       rm.ID,
			AccountID:     acc.ID,
			Identifier:    identifier,
			IP:            ip,
			UserAgent:     ua,
			Method:        method,
			Result:        domainaudit.LoginOutcomeFailure,
			FailureReason: attemptReason,
			OccurredAt:    now,
		}); err != nil {
			return err
		}
		finalOutcome = attemptOutcome
		return nil
	})
	if err != nil {
		return err
	}
	return finalOutcome
}

func (s *AuthService) passwordHashUnchanged(ctx context.Context, tx storage.Store, realmID, accountID, expectedPWHash string) bool {
	if expectedPWHash == "" {
		return true
	}
	creds, err := tx.ListCredentials(ctx, realmID, accountID, domainid.CredentialTypePassword)
	if err != nil {
		return false
	}
	for _, c := range creds {
		if c.RevokedAt == nil && c.SecretHash == expectedPWHash {
			return true
		}
	}
	return false
}
