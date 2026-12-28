package iam

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/fastabc/fastiam/audit"
	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/httpx"
)

// SessionCookieName returns the deterministic host-only cookie name for rm using DefaultSessionBindingResolver.
func SessionCookieName(rm domainid.Realm, https bool) string {
	return DefaultSessionBindingResolver{}.CookieName(context.Background(), rm, https)
}

func requestIsHTTPS(r *http.Request) bool {
	if r == nil {
		return false
	}
	return domain.RequestMetaFrom(r.Context()).HTTPS || r.TLS != nil
}

// RequestCookieName resolves the expected session cookie name for r and rm.
func (s *AuthService) RequestCookieName(r *http.Request, rm domainid.Realm) string {
	var ctx context.Context
	if r != nil {
		ctx = r.Context()
	} else {
		ctx = context.Background()
	}
	return resolveCookieName(ctx, s.sessionBinding, rm, requestIsHTTPS(r))
}

// BuildSessionCookieForContext builds an HttpOnly, SameSite=Lax, host-only session cookie.
// On HTTPS it strictly uses the "__Host-" prefix with Path="/" and Secure=true.
func (s *AuthService) BuildSessionCookieForContext(ctx context.Context, rm domainid.Realm, rawToken string, expiresAt time.Time, https bool) *http.Cookie {
	cookiePath := "/"
	if !https {
		if cp := strings.TrimSpace(rm.SessionPolicy.CookiePath); cp != "" {
			cookiePath = cp
		}
	}
	return &http.Cookie{
		Name:     resolveCookieName(ctx, s.sessionBinding, rm, https),
		Value:    rawToken,
		Path:     cookiePath,
		Expires:  expiresAt.UTC(),
		HttpOnly: true,
		Secure:   https,
		SameSite: http.SameSiteLaxMode,
	}
}

// BuildLogoutCookieForContext builds an expired clearing cookie matching BuildSessionCookieForContext.
func (s *AuthService) BuildLogoutCookieForContext(ctx context.Context, rm domainid.Realm, https bool) *http.Cookie {
	c := s.BuildSessionCookieForContext(ctx, rm, "", time.Unix(0, 0).UTC(), https)
	c.MaxAge = -1
	return c
}

// AuthenticateSession validates a realm-prefixed session token strictly for expectedRealmID.
func (s *AuthService) AuthenticateSession(ctx context.Context, expectedRealmID, rawToken string) (domainid.Principal, domainid.Session, error) {
	return s.authenticateSessionOnStore(ctx, s.store, expectedRealmID, rawToken, true)
}

func (s *AuthService) authenticateSessionOnStore(
	ctx context.Context,
	st storage.Store,
	expectedRealmID string,
	rawToken string,
	allowTouch bool,
) (domainid.Principal, domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Principal{}, domainid.Session{}, err
	}
	expectedRealmID = strings.TrimSpace(expectedRealmID)
	rawToken = strings.TrimSpace(rawToken)
	if expectedRealmID == "" || rawToken == "" {
		return domainid.Principal{}, domainid.Session{}, ErrUnauthorized
	}
	rm, err := s.getRealmOnStore(ctx, st, expectedRealmID)
	if err != nil {
		if errors.Is(err, ErrRealmNotFound) || errors.Is(err, domain.ErrNotFound) {
			return domainid.Principal{}, domainid.Session{}, ErrUnauthorized
		}
		return domainid.Principal{}, domainid.Session{}, err
	}
	if !rm.Enabled {
		return domainid.Principal{}, domainid.Session{}, ErrRealmDisabled
	}

	prefix := s.sessionTokenPrefix(rm.ID)
	if !strings.HasPrefix(rawToken, prefix) {
		return domainid.Principal{}, domainid.Session{}, ErrRealmMismatch
	}
	hash, err := s.tokens.Hash(prefix, sessionTokenDomain(rm.ID), rawToken)
	if err != nil {
		return domainid.Principal{}, domainid.Session{}, ErrUnauthorized
	}

	sess, err := st.GetSessionByTokenHash(ctx, hash)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domainid.Principal{}, domainid.Session{}, ErrSessionExpired
		}
		return domainid.Principal{}, domainid.Session{}, err
	}
	if sess.RealmID != rm.ID {
		return domainid.Principal{}, domainid.Session{}, ErrRealmMismatch
	}
	sessBinding := strings.TrimSpace(sess.BindingKey)
	if sessBinding == "" {
		sessBinding = DefaultSessionBindingResolver{}.BindingKey(ctx)
	}
	wantBinding := resolveBindingKey(ctx, s.sessionBinding)
	if sessBinding != wantBinding {
		return domainid.Principal{}, domainid.Session{}, ErrSessionBindingMismatch
	}
	now := s.now().UTC()
	if sess.RevokedAt != nil || !now.Before(sess.ExpiresAt) {
		return domainid.Principal{}, domainid.Session{}, ErrSessionExpired
	}
	if isSessionIdleExpired(sess, rm.SessionPolicy, now) {
		return domainid.Principal{}, domainid.Session{}, ErrSessionExpired
	}

	acc, err := st.GetAccount(ctx, rm.ID, sess.AccountID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domainid.Principal{}, domainid.Session{}, ErrAccountInactive
		}
		return domainid.Principal{}, domainid.Session{}, err
	}
	if accountAvailable(acc, now) != nil {
		return domainid.Principal{}, domainid.Session{}, ErrAccountInactive
	}

	if allowTouch {
		cutoff := now.Add(-5 * time.Minute)
		if sess.LastSeenAt == nil || sess.LastSeenAt.Before(cutoff) {
			_ = st.TouchSession(ctx, sess.ID, now, cutoff)
		}
	}

	return domainid.Principal{
		Kind:           acc.Kind,
		CredentialKind: domainid.AuthenticatedSession,
		CredentialID:   sess.ID,
		RealmID:        sess.RealmID,
		AccountID:      sess.AccountID,
		DisplayName:    acc.DisplayName,
		Username:       acc.Username,
		Email:          acc.Email,
		AvatarURL:      acc.AvatarURL,
		ClientID:       sess.ClientID,
		SessionID:      sess.ID,
		BindingKey:     sessBinding,
	}, sess, nil
}

// RevokeOwnCredential lets an authenticated human session revoke its account's
// sessions or PATs. Missing and foreign targets both return ErrForbidden.
func (s *AuthService) RevokeOwnCredential(ctx context.Context, kind domainid.AuthenticatedCredentialKind, id string) error {
	p, ok := domainid.PrincipalFrom(ctx)
	if !ok || p.Kind != domainid.AccountKindHuman || p.CredentialKind != domainid.AuthenticatedSession || p.SessionID == "" || id == "" {
		return ErrForbidden
	}
	return s.withAuditTx(ctx, func(tx storage.Store) error {
		actor, err := s.VerifyDeferredCredentialOnStore(ctx, tx, p, "")
		if err != nil {
			return err
		}
		now := s.now().UTC()
		scopeID := ""
		if rm, err := tx.GetRealm(ctx, actor.RealmID); err == nil {
			scopeID = rm.RootScopeID
		}
		switch kind {
		case domainid.AuthenticatedSession:
			sess, err := tx.GetSession(ctx, actor.RealmID, id)
			if errors.Is(err, domain.ErrNotFound) || (err == nil && sess.AccountID != actor.AccountID) {
				return ErrForbidden
			}
			if err != nil {
				return err
			}
			if err := tx.RevokeSession(ctx, actor.RealmID, sess.ID); err != nil {
				return err
			}
			return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
				RealmID:      actor.RealmID,
				ActorID:      actor.AccountID,
				ActorName:    actor.DisplayName,
				ScopeID:      scopeID,
				ResourceType: "session",
				ResourceID:   sess.ID,
				Action:       domainaudit.ActionTokenRevoke,
				Target:       sess.ID,
				Result:       domainaudit.OutcomeSuccess,
				OccurredAt:   now,
			})
		case domainid.AuthenticatedPAT:
			cred, err := tx.GetCredential(ctx, actor.RealmID, id)
			if errors.Is(err, domain.ErrNotFound) || (err == nil && (cred.AccountID != actor.AccountID || cred.Type != domainid.CredentialTypePAT)) {
				return ErrForbidden
			}
			if err != nil {
				return err
			}
			if err := tx.RevokeCredential(ctx, actor.RealmID, cred.ID); err != nil {
				return err
			}
			return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
				RealmID:      actor.RealmID,
				ActorID:      actor.AccountID,
				ActorName:    actor.DisplayName,
				ScopeID:      scopeOrDefault(cred.ScopeID, scopeID),
				ResourceType: "credential",
				ResourceID:   cred.ID,
				Action:       domainaudit.ActionTokenRevoke,
				Target:       cred.ID,
				Result:       domainaudit.OutcomeSuccess,
				OccurredAt:   now,
			})
		default:
			return ErrForbidden
		}
	})
}

// RevokeSession revokes a single session scoped to realmID.
func (s *AuthService) RevokeSession(ctx context.Context, realmID, sessionID string) error {
	err := s.store.RevokeSession(ctx, strings.TrimSpace(realmID), strings.TrimSpace(sessionID))
	if errors.Is(err, domain.ErrNotFound) {
		return ErrSessionExpired
	}
	return err
}

// RevokeAllSessions revokes all active sessions for an account inside realmID.
func (s *AuthService) RevokeAllSessions(ctx context.Context, realmID, accountID string) error {
	return s.store.RevokeAllAccountSessions(ctx, strings.TrimSpace(realmID), strings.TrimSpace(accountID))
}

// Logout revokes the session associated with rawToken (if valid in realmID) and returns an expired clearing cookie.
func (s *AuthService) Logout(ctx context.Context, realmID, rawToken string, https bool) (*http.Cookie, error) {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return nil, err
	}
	prefix := s.sessionTokenPrefix(rm.ID)
	if strings.HasPrefix(strings.TrimSpace(rawToken), prefix) {
		if hash, err := s.tokens.Hash(prefix, sessionTokenDomain(rm.ID), strings.TrimSpace(rawToken)); err == nil {
			if err := s.withAuditTx(ctx, func(tx storage.Store) error {
				sess, err := tx.GetSessionByTokenHash(ctx, hash)
				if errors.Is(err, domain.ErrNotFound) {
					return nil
				}
				if err != nil {
					return err
				}
				if sess.RealmID != rm.ID || sess.RevokedAt != nil {
					return nil
				}
				if err := tx.RevokeSession(ctx, rm.ID, sess.ID); err != nil {
					return err
				}
				return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
					RealmID:      rm.ID,
					ActorID:      sess.AccountID,
					ScopeID:      rm.RootScopeID,
					ResourceType: "session",
					ResourceID:   sess.ID,
					Action:       domainaudit.ActionAuthLogout,
					Target:       sess.ID,
					Result:       domainaudit.OutcomeSuccess,
					OccurredAt:   s.now().UTC(),
				})
			}); err != nil {
				// A clearing cookie must not imply successful revocation when
				// the authoritative transaction or audit write failed.
				return nil, err
			}
		}
	}
	return s.BuildLogoutCookieForContext(ctx, rm, https), nil
}

// AuthenticateAllowedRealms authenticates Bearer, X-API-Key, and session cookies in order.
func (s *AuthService) AuthenticateAllowedRealms(r *http.Request, allowedRealms domainid.RealmSet) (domainid.Principal, bool, error) {
	return s.authenticateAllowedRealms(r, s.store, allowedRealms)
}

func (s *AuthService) authenticateAllowedRealms(r *http.Request, st storage.Store, allowedRealms domainid.RealmSet) (domainid.Principal, bool, error) {
	if r == nil {
		return domainid.Principal{}, false, nil
	}
	token := httpx.ExtractBearerToken(r)
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if token != "" {
		p, err := s.authenticateTokenOnStore(r.Context(), st, token, true, allowedRealms)
		return p, true, err
	}
	if allowedRealms.Empty() || len(r.Header.Values("Cookie")) == 0 {
		return domainid.Principal{}, false, nil
	}

	ctx := r.Context()
	https := requestIsHTTPS(r)
	tried := make(map[string]struct{}, 4)
	if s.realmPriority != nil {
		for _, rid := range s.realmPriority.PreferredRealms(ctx) {
			rid = strings.TrimSpace(rid)
			if rid == "" || !allowedRealms.Has(rid) {
				continue
			}
			if _, seen := tried[rid]; seen {
				continue
			}
			tried[rid] = struct{}{}
			if p, present, err := s.authenticateRealmCookie(r, st, rid, https); present || err != nil {
				return p, present, err
			}
		}
	}
	for realmID := range allowedRealms.Candidates() {
		if _, seen := tried[realmID]; seen {
			continue
		}
		if p, found, err := s.authenticateRealmCookie(r, st, realmID, https); found || err != nil {
			return p, found, err
		}
	}
	return domainid.Principal{}, false, nil
}

func (s *AuthService) authenticateRealmCookie(r *http.Request, st storage.Store, realmID string, https bool) (domainid.Principal, bool, error) {
	ctx := r.Context()
	rm, err := s.getRealmOnStore(ctx, st, realmID)
	if errors.Is(err, ErrRealmNotFound) || errors.Is(err, domain.ErrNotFound) {
		return domainid.Principal{}, false, nil
	}
	if err != nil {
		return domainid.Principal{}, false, err
	}
	if !rm.Enabled {
		return domainid.Principal{}, false, nil
	}
	tok := readSessionCookie(ctx, r, s.sessionBinding, rm, https)
	if tok == "" {
		return domainid.Principal{}, false, nil
	}
	p, _, err := s.authenticateSessionOnStore(ctx, st, rm.ID, tok, true)
	return p, true, err
}

// readSessionCookie strictly enforces __Host- lookup on HTTPS with zero fallback to unprefixed cookies (R3).
func readSessionCookie(ctx context.Context, r *http.Request, resolver SessionBindingResolver, rm domainid.Realm, https bool) string {
	hostName := resolveCookieName(ctx, resolver, rm, true)
	if c, err := r.Cookie(hostName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	if https {
		return ""
	}
	plainName := resolveCookieName(ctx, resolver, rm, false)
	if c, err := r.Cookie(plainName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

func isSessionIdleExpired(sess domainid.Session, pol domainid.SessionPolicy, now time.Time) bool {
	if pol.IdleTimeoutSeconds <= 0 {
		return false
	}
	lastActive := sess.CreatedAt
	if sess.LastSeenAt != nil && sess.LastSeenAt.After(lastActive) {
		lastActive = *sess.LastSeenAt
	}
	idleLimit := time.Duration(pol.IdleTimeoutSeconds) * time.Second
	return !now.Before(lastActive.Add(idleLimit))
}

func (s *AuthService) verifyActiveHumanSession(
	ctx context.Context,
	st storage.Store,
	rm domainid.Realm,
	p domainid.Principal,
	now time.Time,
) (domainid.Account, domainid.Session, error) {
	if !rm.Enabled {
		return domainid.Account{}, domainid.Session{}, ErrRealmDisabled
	}
	if p.RealmID != rm.ID || p.AccountID == "" || p.SessionID == "" || p.Ceiling != nil {
		return domainid.Account{}, domainid.Session{}, ErrForbidden
	}
	if p.Kind != domainid.AccountKindHuman || p.CredentialKind != domainid.AuthenticatedSession {
		return domainid.Account{}, domainid.Session{}, ErrForbidden
	}
	sess, err := st.GetSession(ctx, rm.ID, p.SessionID)
	if err != nil || sess.AccountID != p.AccountID || sess.RevokedAt != nil || !now.Before(sess.ExpiresAt) {
		return domainid.Account{}, domainid.Session{}, ErrSessionExpired
	}
	sessBinding := strings.TrimSpace(sess.BindingKey)
	if sessBinding == "" {
		sessBinding = DefaultSessionBindingResolver{}.BindingKey(ctx)
	}
	wantBinding := resolveBindingKey(ctx, s.sessionBinding)
	if sessBinding != wantBinding {
		return domainid.Account{}, domainid.Session{}, ErrSessionBindingMismatch
	}
	if isSessionIdleExpired(sess, rm.SessionPolicy, now) {
		return domainid.Account{}, domainid.Session{}, ErrSessionExpired
	}
	acc, err := st.GetAccount(ctx, rm.ID, p.AccountID)
	if err != nil {
		return domainid.Account{}, domainid.Session{}, ErrUnauthorized
	}
	if acc.Kind != domainid.AccountKindHuman {
		return domainid.Account{}, domainid.Session{}, ErrForbidden
	}
	if availErr := accountAvailable(acc, now); availErr != nil {
		return domainid.Account{}, domainid.Session{}, availErr
	}
	return acc, sess, nil
}

func (s *AuthService) issueSessionTx(
	ctx context.Context,
	rm domainid.Realm,
	acc domainid.Account,
	expectedPWHash string,
	expectedTOTPHash string,
	clientID string,
	ip, ua, method string,
	https bool,
	now time.Time,
) (SessionResult, error) {
	return s.issueSessionTxWithRehash(ctx, rm, acc, expectedPWHash, nil, expectedTOTPHash, "", clientID, ip, ua, method, https, now)
}

func (s *AuthService) issueSessionTxWithRehash(
	ctx context.Context,
	rm domainid.Realm,
	acc domainid.Account,
	expectedPWHash string,
	rehashCred *domainid.Credential,
	expectedTOTPHash string,
	recoveryCredID string,
	clientID string,
	ip, ua, method string,
	https bool,
	now time.Time,
) (SessionResult, error) {
	return s.issueSession(ctx, nil, rm, acc, expectedPWHash, rehashCred, expectedTOTPHash, recoveryCredID, clientID, ip, ua, method, https, now)
}

func (s *AuthService) issueSession(
	ctx context.Context,
	existing storage.Store,
	rm domainid.Realm,
	acc domainid.Account,
	expectedPWHash string,
	rehashCred *domainid.Credential,
	expectedTOTPHash string,
	recoveryCredID string,
	clientID string,
	ip, ua, method string,
	https bool,
	now time.Time,
) (SessionResult, error) {
	sessID, err := cryptox.RandomID("sess")
	if err != nil {
		return SessionResult{}, err
	}
	rawToken, hash, err := s.tokens.Issue(s.sessionTokenPrefix(rm.ID), sessionTokenDomain(rm.ID))
	if err != nil {
		return SessionResult{}, err
	}
	ttl := time.Duration(rm.SessionPolicy.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	normIP := domain.NormalizeIP(ip)
	cleanUA := audit.CleanUserAgent(ua)
	sess := domainid.Session{
		ID:         sessID,
		RealmID:    rm.ID,
		AccountID:  acc.ID,
		ClientID:   clientID,
		BindingKey: resolveBindingKey(ctx, s.sessionBinding),
		TokenHash:  hash,
		IP:         normIP,
		UserAgent:  cleanUA,
		ExpiresAt:  now.Add(ttl),
		CreatedAt:  now,
	}

	var refreshed domainid.Account
	persist := func(tx storage.Store) error {
		current, err := lockAccountForLoginOnTx(ctx, tx, rm.ID, acc)
		if err != nil {
			return err
		}
		if current.ID != acc.ID || accountAvailable(current, now) != nil {
			return ErrUnauthorized
		}
		if !s.passwordHashUnchanged(ctx, tx, rm.ID, current.ID, expectedPWHash) {
			return ErrUnauthorized
		}
		if !s.totpHashUnchanged(ctx, tx, rm.ID, current.ID, expectedTOTPHash) {
			return ErrUnauthorized
		}
		if recoveryCredID != "" {
			if err := tx.DeleteCredential(ctx, rm.ID, recoveryCredID); err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					return ErrInvalidTOTP
				}
				return err
			}
			if err := s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
				RealmID:      rm.ID,
				ActorID:      current.ID,
				ActorName:    current.DisplayName,
				ScopeID:      rm.RootScopeID,
				ResourceType: "credential",
				ResourceID:   recoveryCredID,
				Action:       domainaudit.ActionTOTPRecoveryRedeem,
				Target:       current.ID,
				Result:       domainaudit.OutcomeSuccess,
				OccurredAt:   now,
			}); err != nil {
				return err
			}
		}
		if rehashCred != nil {
			_ = tx.UpdateCredential(ctx, *rehashCred)
		}
		if err := tx.CreateSession(ctx, sess); err != nil {
			return err
		}
		if current.FailedLoginAttempts != 0 || current.LockedUntil != nil || current.LastLoginFailureAt != nil {
			if err := tx.SetAccountLoginAttempts(ctx, rm.ID, current.ID, 0, nil, nil); err != nil {
				return err
			}
		}
		if err := tx.SetAccountLastLogin(ctx, rm.ID, current.ID, now, normIP, method); err != nil {
			return err
		}
		if err := s.audit.AppendLoginEventOnTx(ctx, tx, domainaudit.LoginEventInput{
			RealmID:    rm.ID,
			AccountID:  current.ID,
			SessionID:  sess.ID,
			Identifier: current.Email,
			IP:         normIP,
			UserAgent:  cleanUA,
			Method:     method,
			Result:     domainaudit.LoginOutcomeSuccess,
			OccurredAt: now,
		}); err != nil {
			return err
		}
		if err := s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      current.ID,
			ActorName:    current.DisplayName,
			IP:           normIP,
			ScopeID:      rm.RootScopeID,
			ResourceType: "session",
			ResourceID:   sess.ID,
			Action:       domainaudit.ActionAuthLogin,
			Target:       current.ID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		}); err != nil {
			return err
		}
		refreshed, err = tx.GetAccount(ctx, rm.ID, current.ID)
		return err
	}
	if existing != nil {
		err = persist(existing)
	} else {
		err = s.withAuditTx(ctx, persist)
	}
	if err != nil {
		return SessionResult{}, err
	}
	sess.TokenHash = ""
	return SessionResult{
		AuthResult: domainid.AuthResult{Token: rawToken, Session: sess, Account: refreshed},
		Cookie:     s.BuildSessionCookieForContext(ctx, rm, rawToken, sess.ExpiresAt, https),
	}, nil
}
