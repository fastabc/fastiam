package iam

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/password"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

const (
	passwordResetTTL = 30 * time.Minute
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)

// SelfRegisterInput strictly whitelists public registration fields.
// Attributes is intentionally omitted so external callers can NEVER inject subject.* ABAC claims.
type SelfRegisterInput struct {
	Email       string `json:"email"`
	Username    string `json:"username,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Password    string `json:"password"`
}

// SelfRegister validates input against the Realm's live AuthPolicy and atomically creates
// the Account, PBKDF2 Password Credential, DefaultRoleIDs bindings, and audit record inside WithPolicyTx.
func (s *AuthService) SelfRegister(ctx context.Context, realmID string, in SelfRegisterInput, meta domain.RequestMeta) (SessionResult, error) {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return SessionResult{}, err
	}
	if !rm.Enabled {
		return SessionResult{}, ErrRealmDisabled
	}
	if !rm.AuthPolicy.SelfRegisterEnabled {
		return SessionResult{}, ErrRegistrationDisabled
	}
	if s.loginRateLimit > 0 && s.limiter != nil {
		rateIP := domain.NormalizeIP(meta.IP)
		rateKey := fmt.Sprintf("register:%s:%s", rm.ID, rateIP)
		allowed, resetAt, err := s.limiter.Take(ctx, rateKey, s.loginRateLimit, s.loginRateWindow)
		if err != nil {
			return SessionResult{}, err
		}
		if !allowed {
			return SessionResult{}, RateLimitError{Retry: resetAt}
		}
	}
	email, err := normalizeEmail(in.Email)
	if err != nil {
		return SessionResult{}, err
	}
	username := ""
	if rawUser := strings.ToLower(strings.TrimSpace(in.Username)); rawUser != "" && rm.AuthPolicy.AllowProfileUsername {
		if !usernamePattern.MatchString(rawUser) {
			return SessionResult{}, fmt.Errorf("%w: invalid username format", domain.ErrInvalid)
		}
		username = rawUser
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName, _, _ = strings.Cut(email, "@")
	}
	if len(displayName) > 255 {
		return SessionResult{}, fmt.Errorf("%w: display_name too long", domain.ErrInvalid)
	}
	if err := s.validateRealmPassword(rm, in.Password); err != nil {
		return SessionResult{}, err
	}
	pwHash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return SessionResult{}, err
	}

	accID, err := cryptox.RandomID("acc")
	if err != nil {
		return SessionResult{}, err
	}
	credID, err := cryptox.RandomID("cred")
	if err != nil {
		return SessionResult{}, err
	}
	now := s.now().UTC()
	var (
		acc         domainid.Account
		commitRealm domainid.Realm
	)
	_, err = s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		latestRealm, err := tx.GetRealm(ctx, rm.ID)
		if err != nil {
			return err
		}
		if !latestRealm.Enabled {
			return ErrRealmDisabled
		}
		if !latestRealm.AuthPolicy.SelfRegisterEnabled {
			return ErrRegistrationDisabled
		}
		commitRealm = latestRealm
		acc = domainid.Account{
			ID:          accID,
			RealmID:     latestRealm.ID,
			Kind:        domainid.AccountKindHuman,
			Username:    username,
			Email:       email,
			DisplayName: displayName,
			AdminState:  domainid.AccountAdminEnabled,
			Attributes:  nil, // Never accept caller-supplied ABAC attributes during self-registration.
			CreatedAt:   now,
		}
		if err := tx.CreateAccount(ctx, acc); err != nil {
			return err
		}
		if err := tx.CreateCredential(ctx, domainid.Credential{
			ID:         credID,
			RealmID:    latestRealm.ID,
			AccountID:  acc.ID,
			Type:       domainid.CredentialTypePassword,
			Name:       "password",
			SecretHash: pwHash,
			CreatedAt:  now,
		}); err != nil {
			return err
		}
		for _, roleID := range latestRealm.AuthPolicy.DefaultRoleIDs {
			if err := bindDefaultRoleOnTx(ctx, tx, latestRealm, acc.ID, roleID, "self-registration default role", now); err != nil {
				return err
			}
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      latestRealm.ID,
			ActorID:      acc.ID,
			ActorName:    acc.DisplayName,
			IP:           meta.IP,
			RequestID:    meta.RequestID,
			ScopeID:      latestRealm.RootScopeID,
			ResourceType: "account",
			ResourceID:   acc.ID,
			Action:       domainaudit.ActionAuthRegister,
			Target:       acc.ID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		})
	})
	if err != nil {
		return SessionResult{}, err
	}
	return s.issueSessionTx(ctx, commitRealm, acc, pwHash, "", "", meta.IP, meta.UserAgent, "password_register", meta.HTTPS, now)
}

// SetPassword sets or replaces an account's password (admin operation), deletes pending resets,
// revokes existing sessions, and writes an audit event atomically inside WithPolicyTx.
func (s *AuthService) SetPassword(ctx context.Context, realmID, accountID, newPassword string) error {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return err
	}
	if err := s.validateRealmPassword(rm, newPassword); err != nil {
		return err
	}
	pwHash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return err
	}
	actorID := accountID
	if p, ok := domainid.PrincipalFrom(ctx); ok && p.AccountID != "" {
		actorID = p.AccountID
	}
	return s.applyPasswordChange(ctx, rm, strings.TrimSpace(accountID), actorID, pwHash, domainaudit.ActionAccountResetPassword, nil)
}

// ChangePassword lets an authenticated human session change its own password after verifying currentPassword.
func (s *AuthService) ChangePassword(ctx context.Context, principal domainid.Principal, currentPassword, newPassword string) error {
	if principal.RealmID == "" || principal.AccountID == "" || principal.SessionID == "" || principal.Ceiling != nil {
		return ErrUnauthorized
	}
	rm, err := s.realms.Get(ctx, principal.RealmID)
	if err != nil {
		return err
	}
	if !rm.Enabled || !rm.AuthPolicy.PasswordLoginEnabled {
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
	err = s.applyPasswordChange(ctx, rm, principal.AccountID, principal.AccountID, pwHash, domainaudit.ActionAuthChangePassword, func(tx storage.Store) error {
		_, _, err := s.verifyActiveHumanSession(ctx, tx, rm, principal, s.now().UTC())
		return err
	})
	if err == nil && s.limiter != nil {
		_ = s.limiter.Reset(ctx, rateKey)
	}
	return err
}

// CreatePasswordReset supersedes previous reset tokens for accountID and returns a single-use
// plaintext proof while persisting only its domain-separated HMAC digest.
func (s *AuthService) CreatePasswordReset(ctx context.Context, realmID, accountID string) (string, time.Time, error) {
	var (
		raw   string
		until time.Time
	)
	actorID := strings.TrimSpace(accountID)
	if p, ok := domainid.PrincipalFrom(ctx); ok && p.AccountID != "" {
		actorID = p.AccountID
	}
	err := s.withAuditTx(ctx, func(tx storage.Store) error {
		var err error
		raw, until, err = s.CreatePasswordResetOnTx(ctx, tx, realmID, accountID)
		if err != nil {
			return err
		}
		rm, err := tx.GetRealm(ctx, strings.TrimSpace(realmID))
		if err != nil {
			return err
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID: rm.ID, ActorID: actorID, ScopeID: rm.RootScopeID,
			ResourceType: "account", ResourceID: strings.TrimSpace(accountID),
			Action: domainaudit.ActionAccountResetLink, Target: strings.TrimSpace(accountID),
			Result: domainaudit.OutcomeSuccess, OccurredAt: s.now().UTC(),
		})
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return raw, until, nil
}

// RedeemPasswordReset atomically consumes a single-use password reset proof, updates the password,
// and revokes all active sessions in the same transaction.
func (s *AuthService) RedeemPasswordReset(ctx context.Context, realmID, rawToken, newPassword string) error {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return err
	}
	if !rm.Enabled {
		return ErrRealmDisabled
	}
	if !rm.AuthPolicy.PasswordLoginEnabled {
		return ErrLocalPasswordDisabled
	}
	digest, err := s.tokens.Hash(s.resetTokenPrefix(rm.ID), resetTokenDomain(rm.ID), strings.TrimSpace(rawToken))
	if err != nil {
		return ErrTokenExpired
	}
	if err := s.validateRealmPassword(rm, newPassword); err != nil {
		return err
	}
	pwHash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	_, err = s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		accountID, err := tx.ConsumePasswordReset(ctx, rm.ID, digest, now)
		if errors.Is(err, domain.ErrNotFound) {
			return ErrTokenExpired
		}
		if err != nil {
			return err
		}
		acc, err := tx.GetAccount(ctx, rm.ID, accountID)
		if err != nil {
			return ErrUnauthorized
		}
		if accountAvailable(acc, now) != nil {
			return ErrAccountInactive
		}
		if err := s.SetPasswordHashOnTx(ctx, tx, rm.ID, acc.ID, pwHash); err != nil {
			return err
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID: rm.ID, ActorID: acc.ID, ActorName: acc.DisplayName, ScopeID: rm.RootScopeID,
			ResourceType: "account", ResourceID: acc.ID, Action: domainaudit.ActionAuthResetPassword, Target: acc.ID,
			Result: domainaudit.OutcomeSuccess, OccurredAt: now,
		})
	})
	return err
}

// CreatePasswordResetOnTx issues a single-use password reset proof on an existing transaction.
func (s *AuthService) CreatePasswordResetOnTx(ctx context.Context, tx storage.Store, realmID, accountID string) (string, time.Time, error) {
	rm, err := tx.GetRealm(ctx, strings.TrimSpace(realmID))
	if errors.Is(err, domain.ErrNotFound) {
		return "", time.Time{}, ErrRealmNotFound
	}
	if err != nil {
		return "", time.Time{}, err
	}
	if !rm.Enabled {
		return "", time.Time{}, ErrRealmDisabled
	}
	if !rm.AuthPolicy.PasswordLoginEnabled {
		return "", time.Time{}, ErrLocalPasswordDisabled
	}
	raw, digest, err := s.tokens.Issue(s.resetTokenPrefix(rm.ID), resetTokenDomain(rm.ID))
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.now().UTC()
	until := now.Add(passwordResetTTL)
	acc, err := tx.GetAccount(ctx, rm.ID, strings.TrimSpace(accountID))
	if errors.Is(err, domain.ErrNotFound) {
		return "", time.Time{}, ErrAccountInactive
	}
	if err != nil {
		return "", time.Time{}, err
	}
	if accountAvailable(acc, now) != nil {
		return "", time.Time{}, ErrAccountInactive
	}
	if err := tx.DeletePasswordResets(ctx, rm.ID, acc.ID); err != nil {
		return "", time.Time{}, err
	}
	if err := tx.PutPasswordReset(ctx, domainid.PasswordReset{TokenHash: digest, RealmID: rm.ID, AccountID: acc.ID, ExpiresAt: until, CreatedAt: now}); err != nil {
		return "", time.Time{}, err
	}
	return raw, until, nil
}

// UnlockAccountOnTx resets brute-force failure counts and restores a locked account on an existing transaction.
func (s *AuthService) UnlockAccountOnTx(ctx context.Context, tx storage.Store, realmID, accountID string) (domainid.Account, error) {
	realmID = strings.TrimSpace(realmID)
	accountID = strings.TrimSpace(accountID)
	acc, err := tx.GetAccount(ctx, realmID, accountID)
	if err != nil {
		return domainid.Account{}, err
	}
	if acc.EffectiveAdminState() != domainid.AccountAdminLockedPermanent && acc.FailedLoginAttempts == 0 && acc.LockedUntil == nil && acc.LastLoginFailureAt == nil {
		return acc, nil
	}
	if acc.EffectiveAdminState() == domainid.AccountAdminLockedPermanent {
		acc.AdminState = domainid.AccountAdminEnabled
		acc.FailedLoginAttempts = 0
		acc.LastLoginFailureAt = nil
		acc.LockedUntil = nil
		if err := tx.UpdateAccount(ctx, acc); err != nil {
			return domainid.Account{}, err
		}
		return tx.GetAccount(ctx, realmID, accountID)
	}
	if err := tx.SetAccountLoginAttempts(ctx, realmID, accountID, 0, nil, nil); err != nil {
		return domainid.Account{}, err
	}
	return tx.GetAccount(ctx, realmID, accountID)
}

// SetPasswordHashOnTx replaces an account's password credential using a pre-computed hash inside an existing transaction.
func (s *AuthService) SetPasswordHashOnTx(ctx context.Context, tx storage.Store, realmID, accountID, pwHash string) error {
	now := s.now().UTC()
	if err := upsertPasswordCredentialOnTx(ctx, tx, realmID, accountID, pwHash, now); err != nil {
		return err
	}
	if err := tx.DeletePasswordResets(ctx, realmID, accountID); err != nil {
		return err
	}
	return tx.RevokeAllAccountSessions(ctx, realmID, accountID)
}

// ValidateRealmPassword validates pw against the Realm's active PasswordPolicy.
func (s *AuthService) ValidateRealmPassword(rm domainid.Realm, pw string) error {
	return s.validateRealmPassword(rm, pw)
}

// UnlockAccount resets brute-force failure counts and restores a locked account to active status.
func (s *AuthService) UnlockAccount(ctx context.Context, realmID, accountID string) (domainid.Account, error) {
	var out domainid.Account
	err := s.withAuditTx(ctx, func(tx storage.Store) error {
		var err error
		out, err = s.UnlockAccountOnTx(ctx, tx, realmID, accountID)
		if err != nil {
			return err
		}
		actorID, actorName := auditActorFromContext(ctx, out.ID)
		scopeID := ""
		if rm, err := tx.GetRealm(ctx, out.RealmID); err == nil {
			scopeID = rm.RootScopeID
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      out.RealmID,
			ActorID:      actorID,
			ActorName:    actorName,
			ScopeID:      scopeID,
			ResourceType: "account",
			ResourceID:   out.ID,
			Action:       domainaudit.ActionAccountUnlock,
			Target:       out.ID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   s.now().UTC(),
		})
	})
	return out, err
}

// BootstrapOptions configures initial system state applied when creating the
// root scope node and built-in system realm atomically during bootstrap.
type BootstrapOptions struct {
	RootName   string
	BasePath   string
	SessionTTL time.Duration
}

// BootstrapSystemOwner idempotently initializes the single system realm owner account,
// PBKDF2 password credential, root PolicyBinding (role_system_owner), and bootstrap marker
// atomically inside WithPolicyTx. Subsequent calls return (existingAccount, false, nil).
func (s *AuthService) BootstrapSystemOwner(ctx context.Context, email, rawPassword, displayName string) (domainid.Account, bool, error) {
	return s.BootstrapSystemOwnerWithOptions(ctx, email, rawPassword, displayName, BootstrapOptions{})
}

func normalizePage(limit, offset, def, maxLimit int) (int, int) {
	if limit <= 0 {
		limit = def
	}
	if maxLimit > 0 && limit > maxLimit {
		limit = maxLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

func findBootstrappedOwner(ctx context.Context, st storage.Store, normEmail string) (domainid.Account, bool, error) {
	bindings, err := st.ListBindingsByScopes(ctx, domainid.SystemRealmID, []string{authz.RootScopeID})
	if err != nil {
		return domainid.Account{}, false, err
	}
	for _, b := range bindings {
		if b.RoleID == domainid.SystemOwnerRoleID && b.SubjectType == authz.SubjectTypeAccount {
			existing, err := st.GetAccount(ctx, domainid.SystemRealmID, b.SubjectID)
			if err == nil {
				return existing, true, nil
			}
			if !errors.Is(err, domain.ErrNotFound) {
				return domainid.Account{}, false, err
			}
		}
	}
	if existing, err := st.GetAccountByEmail(ctx, domainid.SystemRealmID, normEmail); err == nil {
		return existing, true, nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domainid.Account{}, false, err
	}
	return domainid.Account{}, false, nil
}

// BootstrapSystemOwnerWithOptions behaves like BootstrapSystemOwner while also applying
// root scope naming, system realm CookiePath (BasePath), and initial SessionTTL inside
// the same atomic WithPolicyTx so a failed bootstrap leaves zero partial records or
// policy revision bumps.
func (s *AuthService) BootstrapSystemOwnerWithOptions(
	ctx context.Context,
	email, rawPassword, displayName string,
	opts BootstrapOptions,
) (domainid.Account, bool, error) {
	normEmail, err := normalizeEmail(email)
	if err != nil {
		return domainid.Account{}, false, err
	}
	if err := password.DefaultPolicy().Validate(rawPassword); err != nil {
		return domainid.Account{}, false, fmt.Errorf("%w: %v", ErrInvalidPassword, err)
	}
	if opts.SessionTTL < 0 || (opts.SessionTTL > 0 && opts.SessionTTL < time.Second) {
		return domainid.Account{}, false, fmt.Errorf("%w: session_ttl must be at least 1s", domain.ErrInvalid)
	}
	if existing, found, err := findBootstrappedOwner(ctx, s.store, normEmail); err != nil {
		return domainid.Account{}, false, err
	} else if found {
		return existing, false, nil
	}

	// Hash outside the DB transaction so we never hold a writer lock during 120k PBKDF2.
	pwHash, err := s.hasher.Hash(rawPassword)
	if err != nil {
		return domainid.Account{}, false, err
	}
	name, rootName := strings.TrimSpace(displayName), strings.TrimSpace(opts.RootName)
	if name == "" {
		name = "System Owner"
	}
	if rootName == "" {
		rootName = "Root"
	}
	now := s.now().UTC()
	var (
		out     domainid.Account
		created bool
	)
	_, err = s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		if existing, found, err := findBootstrappedOwner(ctx, tx, normEmail); err != nil {
			return err
		} else if found {
			out = existing
			return nil
		}
		if _, err := tx.GetScopeNode(ctx, authz.RootScopeID); errors.Is(err, domain.ErrNotFound) {
			if err := tx.CreateScopeNode(ctx, authz.ScopeNode{
				ID: authz.RootScopeID, Path: "/" + authz.RootScopeID, Kind: authz.ScopeKindPlatform, Slug: authz.RootScopeID, Name: rootName, CreatedAt: now,
			}); err != nil && !errors.Is(err, domain.ErrConflict) {
				return err
			}
		} else if err != nil {
			return err
		}
		if _, err := tx.GetRealm(ctx, domainid.SystemRealmID); errors.Is(err, domain.ErrNotFound) {
			sp := domainid.DefaultSessionPolicy(domainid.SystemRealmID, opts.BasePath)
			sp.CookiePath = NormalizeCookiePath(opts.BasePath)
			if opts.SessionTTL >= time.Second {
				sp.TTLSeconds = int(opts.SessionTTL / time.Second)
			}
			if err := tx.CreateRealm(ctx, domainid.Realm{
				ID: domainid.SystemRealmID, Name: "System", Description: "Built-in platform administration realm",
				System: true, Enabled: true, RootScopeID: authz.RootScopeID, Boundary: []string{"*"},
				AuthPolicy: domainid.DefaultAuthPolicy(), SessionPolicy: sp, CreatedAt: now,
			}); err != nil && !errors.Is(err, domain.ErrConflict) {
				return err
			}
		} else if err != nil {
			return err
		}
		if _, err := tx.GetRole(ctx, domainid.SystemOwnerRoleID); errors.Is(err, domain.ErrNotFound) {
			if err := tx.UpsertRole(ctx, authz.PolicyRole{
				ID: domainid.SystemOwnerRoleID, RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID,
				SystemRealmOnly: true, Name: "System Owner", Description: "Full administrative access across the entire scope tree",
				BuiltIn: true, Rules: map[string]authz.Effect{"*": authz.EffectAllow}, CreatedAt: now,
			}); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}

		accID, err := cryptox.RandomID("acc")
		if err != nil {
			return err
		}
		acc := domainid.Account{ID: accID, RealmID: domainid.SystemRealmID, Kind: domainid.AccountKindHuman, Email: normEmail, DisplayName: name, AdminState: domainid.AccountAdminEnabled, CreatedAt: now}
		if err := tx.CreateAccount(ctx, acc); err != nil {
			return err
		}
		if err := upsertPasswordCredentialOnTx(ctx, tx, domainid.SystemRealmID, acc.ID, pwHash, now); err != nil {
			return err
		}
		bndID, err := cryptox.RandomID("bnd")
		if err != nil {
			return err
		}
		if err := tx.CreateBinding(ctx, authz.PolicyBinding{
			ID: bndID, ScopeID: authz.RootScopeID, RealmID: domainid.SystemRealmID,
			SubjectType: authz.SubjectTypeAccount, SubjectID: acc.ID, RoleID: domainid.SystemOwnerRoleID,
			Inheritable: true, Reason: "bootstrap system owner", CreatedAt: now,
		}); err != nil {
			return err
		}
		if err := s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID: domainid.SystemRealmID, ActorID: acc.ID, ActorName: acc.DisplayName, ScopeID: authz.RootScopeID,
			ResourceType: "account", ResourceID: acc.ID, Action: domainaudit.ActionSystemBootstrap, Target: acc.ID, Result: domainaudit.OutcomeSuccess, OccurredAt: now,
		}); err != nil {
			return err
		}
		loaded, err := tx.GetAccount(ctx, domainid.SystemRealmID, acc.ID)
		if err != nil {
			return err
		}
		out, created = loaded, true
		return nil
	})
	if err != nil {
		return domainid.Account{}, false, err
	}
	if created {
		s.realms.Invalidate()
	}
	return out, created, nil
}

func (s *AuthService) applyPasswordChange(ctx context.Context, rm domainid.Realm, accountID, actorID, pwHash, action string, extraCheck func(tx storage.Store) error) error {
	now := s.now().UTC()
	_, err := s.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		if extraCheck != nil {
			if err := extraCheck(tx); err != nil {
				return err
			}
		}
		acc, err := tx.GetAccount(ctx, rm.ID, accountID)
		if errors.Is(err, domain.ErrNotFound) {
			return ErrAccountInactive
		}
		if err != nil {
			return err
		}
		if err := s.SetPasswordHashOnTx(ctx, tx, rm.ID, acc.ID, pwHash); err != nil {
			return err
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID: rm.ID, ActorID: actorID, ScopeID: rm.RootScopeID, ResourceType: "account", ResourceID: acc.ID,
			Action: action, Target: acc.ID, Result: domainaudit.OutcomeSuccess, OccurredAt: now,
		})
	})
	return err
}

func upsertPasswordCredentialOnTx(ctx context.Context, tx storage.Store, realmID, accountID, pwHash string, now time.Time) error {
	existing, err := tx.ListCredentials(ctx, realmID, accountID, domainid.CredentialTypePassword)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		c := existing[0]
		c.SecretHash = pwHash
		c.RevokedAt = nil
		if err := tx.UpdateCredential(ctx, c); err != nil {
			return err
		}
		for _, dup := range existing[1:] {
			_ = tx.DeleteCredential(ctx, realmID, dup.ID)
		}
		return nil
	}
	credID, err := cryptox.RandomID("cred")
	if err != nil {
		return err
	}
	return tx.CreateCredential(ctx, domainid.Credential{
		ID:         credID,
		RealmID:    realmID,
		AccountID:  accountID,
		Type:       domainid.CredentialTypePassword,
		Name:       "password",
		SecretHash: pwHash,
		CreatedAt:  now,
	})
}

func (s *AuthService) validateRealmPassword(rm domainid.Realm, pw string) error {
	pol := toAuthkitPasswordPolicy(rm.AuthPolicy.PasswordPolicy)
	if err := pol.Validate(pw); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPassword, err)
	}
	return nil
}

func normalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || len(email) > 255 {
		return "", fmt.Errorf("%w: invalid email address", domain.ErrInvalid)
	}
	return email, nil
}
