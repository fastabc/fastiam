package iam

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/totp"

	dompkg "github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

const (
	totpReplayWindow      = 90 * time.Second
	totpRecoveryCodeCount = 8
)

// TOTPSetupResult contains the unpersisted Base32 secret, grouped manual-entry secret,
// and otpauth:// QR provisioning URI (rendered to QR client-side).
// The credential only becomes active after EnableTOTP verifies a live 6-digit code.
type TOTPSetupResult struct {
	Secret        string `json:"secret"`
	SecretGrouped string `json:"secret_grouped"`
	OTPAuthURI    string `json:"otpauth_uri"`
	Issuer        string `json:"issuer"`
	AccountLabel  string `json:"account_label"`
}

// TOTPEnableResult is returned once by EnableTOTP when TOTP MFA is activated.
// RecoveryCodes contains 8 one-time XXXX-XXXX backup codes that are never stored
// or retrievable in plaintext again.
type TOTPEnableResult struct {
	Enabled       bool     `json:"enabled"`
	RecoveryCodes []string `json:"recovery_codes"`
}

func totpAAD(realmID, accountID string) string {
	return "totp:" + realmID + ":" + accountID
}

func totpRecoveryDomain(realmID, accountID string) string {
	return cryptox.Domain("realm", realmID, "account", accountID, "totp_recovery")
}

func totpStepReplayKey(realmID, accountID string, step int64) string {
	return "totp_step:" + realmID + ":" + accountID + ":" + strconv.FormatInt(step, 10)
}

// SetupTOTP generates a fresh 160-bit Base32 TOTP secret and otpauth URI
// without persisting an active credential (preventing unconfirmed MFA activation).
func (s *AuthService) SetupTOTP(ctx context.Context, realmID, accountID string) (TOTPSetupResult, error) {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return TOTPSetupResult{}, err
	}
	if !rm.Enabled {
		return TOTPSetupResult{}, ErrRealmDisabled
	}
	if rm.AuthPolicy.MFAMode == domainid.MFAModeOff {
		return TOTPSetupResult{}, ErrMFADisabled
	}
	acc, err := s.store.GetAccount(ctx, rm.ID, strings.TrimSpace(accountID))
	if errors.Is(err, dompkg.ErrNotFound) {
		return TOTPSetupResult{}, ErrAccountInactive
	}
	if err != nil {
		return TOTPSetupResult{}, err
	}
	if availErr := accountAvailable(acc, s.now().UTC()); availErr != nil {
		return TOTPSetupResult{}, availErr
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		return TOTPSetupResult{}, err
	}
	label := acc.Email
	if label == "" {
		label = acc.Username
	}
	if label == "" {
		label = acc.ID
	}
	uri := totp.BuildOTPAuthURI(s.totpIssuer, label, secret)
	return TOTPSetupResult{
		Secret:        secret,
		SecretGrouped: totp.FormatSecretGrouped(secret),
		OTPAuthURI:    uri,
		Issuer:        s.totpIssuer,
		AccountLabel:  label,
	}, nil
}

// EnableTOTP verifies code against secret first, then encrypts secret via SecretBox with
// AAD (realm_id, account_id, "totp"), persists 8 domain-separated hashed one-time recovery codes
// in the credential store, activates the account's TOTP credential, and returns the plaintext
// recovery codes once.
func (s *AuthService) EnableTOTP(ctx context.Context, realmID, accountID, secret, code string) (TOTPEnableResult, error) {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return TOTPEnableResult{}, err
	}
	if !rm.Enabled {
		return TOTPEnableResult{}, ErrRealmDisabled
	}
	if rm.AuthPolicy.MFAMode == domainid.MFAModeOff {
		return TOTPEnableResult{}, ErrMFADisabled
	}
	cleanSecret := totp.NormalizeSecret(secret)
	now := s.now().UTC()
	step, ok := totp.VerifyStep(cleanSecret, code, now)
	if !ok {
		return TOTPEnableResult{}, ErrInvalidTOTP
	}
	accountID = strings.TrimSpace(accountID)
	sealed, err := s.secretBox.Seal([]byte(cleanSecret), []byte(totpAAD(rm.ID, accountID)))
	if err != nil {
		return TOTPEnableResult{}, err
	}

	recoveryCodes, err := totp.GenerateRecoveryCodes(totpRecoveryCodeCount)
	if err != nil {
		return TOTPEnableResult{}, err
	}
	recDomain := totpRecoveryDomain(rm.ID, accountID)
	recCreds := make([]domainid.Credential, 0, len(recoveryCodes))
	for i, rc := range recoveryCodes {
		rcID, err := cryptox.RandomID("cred")
		if err != nil {
			return TOTPEnableResult{}, err
		}
		digest, err := s.tokens.Sign(recDomain, []byte(rc))
		if err != nil {
			return TOTPEnableResult{}, err
		}
		recCreds = append(recCreds, domainid.Credential{
			ID:         rcID,
			RealmID:    rm.ID,
			AccountID:  accountID,
			Type:       domainid.CredentialTypeTOTPRecovery,
			Name:       fmt.Sprintf("recovery-%d", i+1),
			SecretHash: digest,
			CreatedAt:  now,
		})
	}

	// Reserve outside the retryable transaction but before replacing credentials.
	// A storage failure may consume one time step; a coordinator failure must
	// never leave MFA active without returning the one-time recovery codes.
	if err := s.recordTOTPStepReplay(ctx, rm.ID, accountID, step); err != nil {
		return TOTPEnableResult{}, err
	}
	err = s.withAuditTx(ctx, func(tx storage.Store) error {
		rm, err := tx.GetRealm(ctx, rm.ID)
		if err != nil {
			return err
		}
		if !rm.Enabled {
			return ErrRealmDisabled
		}
		if rm.AuthPolicy.MFAMode == domainid.MFAModeOff {
			return ErrMFADisabled
		}
		acc, err := tx.GetAccount(ctx, rm.ID, accountID)
		if errors.Is(err, dompkg.ErrNotFound) {
			return ErrAccountInactive
		}
		if err != nil {
			return err
		}
		if availErr := accountAvailable(acc, now); availErr != nil {
			return availErr
		}
		for _, credType := range []domainid.CredentialType{domainid.CredentialTypeTOTP, domainid.CredentialTypeTOTPRecovery} {
			existing, err := tx.ListCredentials(ctx, rm.ID, acc.ID, credType)
			if err != nil {
				return err
			}
			for _, c := range existing {
				if err := tx.DeleteCredential(ctx, rm.ID, c.ID); err != nil && !errors.Is(err, dompkg.ErrNotFound) {
					return err
				}
			}
		}
		credID, err := cryptox.RandomID("cred")
		if err != nil {
			return err
		}
		if err := tx.UpsertCredential(ctx, domainid.Credential{
			ID:         credID,
			RealmID:    rm.ID,
			AccountID:  acc.ID,
			Type:       domainid.CredentialTypeTOTP,
			Name:       "authenticator",
			SecretHash: sealed,
			CreatedAt:  now,
		}); err != nil {
			return err
		}
		for _, rcCred := range recCreds {
			rcCred.AccountID = acc.ID
			if err := tx.CreateCredential(ctx, rcCred); err != nil {
				return err
			}
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      acc.ID,
			ActorName:    acc.DisplayName,
			ScopeID:      rm.RootScopeID,
			ResourceType: "credential",
			ResourceID:   credID,
			Action:       domainaudit.ActionTOTPEnable,
			Target:       acc.ID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		})
	})
	if err != nil {
		return TOTPEnableResult{}, err
	}
	return TOTPEnableResult{
		Enabled:       true,
		RecoveryCodes: recoveryCodes,
	}, nil
}

// DisableTOTP verifies a live 6-digit TOTP code before revoking the active TOTP credential
// and deleting all one-time recovery code credentials for the account.
func (s *AuthService) DisableTOTP(ctx context.Context, realmID, accountID, code string) error {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return err
	}
	if !rm.Enabled {
		return ErrRealmDisabled
	}
	if rm.AuthPolicy.MFAMode == domainid.MFAModeRequired {
		return ErrMFARequired
	}
	accountID = strings.TrimSpace(accountID)
	now := s.now().UTC()
	if s.loginRateLimit > 0 && s.limiter != nil {
		rateKey := fmt.Sprintf("totp_disable:%s:%s", rm.ID, accountID)
		allowed, resetAt, err := s.limiter.Take(ctx, rateKey, s.loginRateLimit, s.loginRateWindow)
		if err != nil {
			return err
		}
		if !allowed {
			return RateLimitError{Retry: resetAt}
		}
	}
	acc, err := s.store.GetAccount(ctx, rm.ID, accountID)
	if errors.Is(err, dompkg.ErrNotFound) {
		return ErrAccountInactive
	}
	if err != nil {
		return err
	}
	if availErr := accountAvailable(acc, now); availErr != nil {
		return availErr
	}
	active, ok, err := s.activeTOTPCredential(ctx, s.store, rm.ID, acc.ID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidTOTP
	}
	valid, err := s.verifyTOTPCredentialWithReplay(ctx, rm.ID, acc.ID, active.SecretHash, code, now)
	if err != nil {
		return err
	}
	var recoveryCredID string
	if !valid {
		recoveryCredID, err = s.matchRecoveryCode(ctx, s.store, rm, acc, code)
		if err != nil {
			return err
		}
		if recoveryCredID == "" {
			meta := dompkg.RequestMetaFrom(ctx)
			return s.recordPasswordFailureAndLockout(ctx, rm, acc, "", acc.Email, meta.IP, meta.UserAgent, "totp_disable", "invalid_totp", ErrInvalidTOTP, now)
		}
	}

	return s.withAuditTx(ctx, func(tx storage.Store) error {
		rm, err := tx.GetRealm(ctx, rm.ID)
		if err != nil {
			return err
		}
		if !rm.Enabled {
			return ErrRealmDisabled
		}
		if rm.AuthPolicy.MFAMode == domainid.MFAModeRequired {
			return ErrMFARequired
		}
		txAcc, err := tx.GetAccount(ctx, rm.ID, accountID)
		if errors.Is(err, dompkg.ErrNotFound) {
			return ErrAccountInactive
		}
		if err != nil {
			return err
		}
		if availErr := accountAvailable(txAcc, now); availErr != nil {
			return availErr
		}
		txActive, ok, err := s.activeTOTPCredential(ctx, tx, rm.ID, txAcc.ID)
		if err != nil {
			return err
		}
		if !ok || txActive.ID != active.ID || txActive.SecretHash != active.SecretHash {
			return ErrInvalidTOTP
		}
		recCreds, err := tx.ListCredentials(ctx, rm.ID, txAcc.ID, domainid.CredentialTypeTOTPRecovery)
		if err != nil {
			return err
		}
		if recoveryCredID != "" {
			found := false
			for _, c := range recCreds {
				if c.ID == recoveryCredID && c.RevokedAt == nil && c.SecretHash != "" {
					found = true
					break
				}
			}
			if !found {
				return ErrInvalidTOTP
			}
		}
		if err := tx.RevokeCredential(ctx, rm.ID, txActive.ID); err != nil {
			return err
		}
		for _, c := range recCreds {
			if err := tx.DeleteCredential(ctx, rm.ID, c.ID); err != nil && !errors.Is(err, dompkg.ErrNotFound) {
				return err
			}
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      txAcc.ID,
			ActorName:    txAcc.DisplayName,
			ScopeID:      rm.RootScopeID,
			ResourceType: "credential",
			ResourceID:   txActive.ID,
			Action:       domainaudit.ActionTOTPDisable,
			Target:       txAcc.ID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		})
	})
}

// AdminResetAccountMFA deletes all TOTP and TOTP recovery credentials for accountID in realmID
// inside a transaction and writes an audit record attributed to actorID so administrators can
// rescue locked-out accounts (even under MFAModeRequired).
func (s *AuthService) AdminResetAccountMFA(ctx context.Context, realmID, accountID, actorID string) error {
	rm, err := s.realms.Get(ctx, realmID)
	if err != nil {
		return err
	}
	if !rm.Enabled {
		return ErrRealmDisabled
	}
	return s.withAuditTx(ctx, func(tx storage.Store) error {
		return s.AdminResetAccountMFAOnTx(ctx, tx, rm, accountID, actorID)
	})
}

// AdminResetAccountMFAOnTx deletes all TOTP and TOTP recovery credentials for accountID in rm
// on an existing storage transaction tx and records an audit event.
func (s *AuthService) AdminResetAccountMFAOnTx(ctx context.Context, tx storage.Store, rm domainid.Realm, accountID, actorID string) error {
	accountID = strings.TrimSpace(accountID)
	actorID = strings.TrimSpace(actorID)
	acc, err := tx.GetAccount(ctx, rm.ID, accountID)
	if errors.Is(err, dompkg.ErrNotFound) {
		return ErrAccountInactive
	}
	if err != nil {
		return err
	}
	for _, credType := range []domainid.CredentialType{domainid.CredentialTypeTOTP, domainid.CredentialTypeTOTPRecovery} {
		creds, err := tx.ListCredentials(ctx, rm.ID, acc.ID, credType)
		if err != nil {
			return err
		}
		for _, c := range creds {
			if err := tx.DeleteCredential(ctx, rm.ID, c.ID); err != nil && !errors.Is(err, dompkg.ErrNotFound) {
				return err
			}
		}
	}
	return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
		RealmID:      rm.ID,
		ActorID:      actorID,
		ScopeID:      rm.RootScopeID,
		ResourceType: "account",
		ResourceID:   acc.ID,
		Action:       domainaudit.ActionTOTPAdminReset,
		Target:       acc.ID,
		Result:       domainaudit.OutcomeSuccess,
		OccurredAt:   s.now().UTC(),
	})
}

// HasActiveTOTP reports whether the account currently has an enrolled, unrevoked TOTP credential.
func (s *AuthService) HasActiveTOTP(ctx context.Context, realmID, accountID string) (bool, error) {
	_, ok, err := s.activeTOTPCredential(ctx, s.store, strings.TrimSpace(realmID), strings.TrimSpace(accountID))
	return ok, err
}

// CountActiveRecoveryCodes returns the number of unredeemed TOTP recovery codes remaining for an account.
func (s *AuthService) CountActiveRecoveryCodes(ctx context.Context, realmID, accountID string) (int, error) {
	creds, err := s.store.ListCredentials(ctx, strings.TrimSpace(realmID), strings.TrimSpace(accountID), domainid.CredentialTypeTOTPRecovery)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, c := range creds {
		if c.RevokedAt == nil && c.SecretHash != "" {
			count++
		}
	}
	return count, nil
}

// VerifyAccountTOTP checks code against the account's active encrypted TOTP credential
// using RFC 6238 VerifyStep and enforces 90-second single-use replay protection per time step.
func (s *AuthService) VerifyAccountTOTP(ctx context.Context, realmID, accountID, code string) (bool, error) {
	realmID = strings.TrimSpace(realmID)
	accountID = strings.TrimSpace(accountID)
	cred, ok, err := s.activeTOTPCredential(ctx, s.store, realmID, accountID)
	if err != nil || !ok {
		return false, err
	}
	return s.verifyTOTPCredentialWithReplay(ctx, realmID, accountID, cred.SecretHash, code, s.now().UTC())
}

func (s *AuthService) activeTOTPCredential(ctx context.Context, st storage.CredentialStore, realmID, accountID string) (domainid.Credential, bool, error) {
	creds, err := st.ListCredentials(ctx, realmID, accountID, domainid.CredentialTypeTOTP)
	if err != nil {
		return domainid.Credential{}, false, err
	}
	for _, c := range creds {
		if c.RevokedAt == nil && c.SecretHash != "" {
			return c, true, nil
		}
	}
	return domainid.Credential{}, false, nil
}

func (s *AuthService) checkTOTPStep(realmID, accountID, sealedSecret, code string, now time.Time) (int64, bool, error) {
	secretBytes, err := s.secretBox.Open(sealedSecret, []byte(totpAAD(realmID, accountID)))
	secret := string(secretBytes)
	if err != nil {
		return 0, false, fmt.Errorf("iam: totp credential unavailable: %w", err)
	}
	step, ok := totp.VerifyStep(secret, code, now)
	return step, ok, nil
}

func (s *AuthService) recordTOTPStepReplay(ctx context.Context, realmID, accountID string, step int64) error {
	if s.limiter == nil {
		return nil
	}
	allowed, _, err := s.limiter.Take(ctx, totpStepReplayKey(realmID, accountID, step), 1, totpReplayWindow)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrTOTPReplayed
	}
	return nil
}

func (s *AuthService) verifyTOTPCredentialWithReplay(ctx context.Context, realmID, accountID, sealedSecret, code string, now time.Time) (bool, error) {
	step, ok, err := s.checkTOTPStep(realmID, accountID, sealedSecret, code, now)
	if err != nil || !ok {
		return false, err
	}
	if err := s.recordTOTPStepReplay(ctx, realmID, accountID, step); err != nil {
		return false, err
	}
	return true, nil
}

// verifyAccountMFAOnLogin enforces TOTP (with single-use step replay protection) or validates
// a one-time recovery code when the account has an active TOTP credential.
// Returns the active TOTP SecretHash (for TOCTOU verification inside issueSessionTxWithRehash)
// and an optional recoveryCredID to be atomically consumed inside the session issuance tx.
func (s *AuthService) verifyAccountMFAOnLogin(
	ctx context.Context,
	rm domainid.Realm,
	acc domainid.Account,
	expectedPWHash string,
	totpCode string,
	identifier, ip, ua, method string,
	now time.Time,
) (string, string, error) {
	active, ok, err := s.activeTOTPCredential(ctx, s.store, rm.ID, acc.ID)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return "", "", nil
	}
	if rm.AuthPolicy.MFAMode == domainid.MFAModeOff {
		return active.SecretHash, "", nil
	}
	code := strings.TrimSpace(totpCode)
	if code == "" {
		return "", "", ErrTOTPRequired
	}
	valid, err := s.verifyTOTPCredentialWithReplay(ctx, rm.ID, acc.ID, active.SecretHash, code, now)
	if errors.Is(err, ErrTOTPReplayed) {
		_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, identifier, ip, ua, method, "replayed_totp")
		return "", "", ErrTOTPReplayed
	}
	if err != nil {
		return "", "", err
	}
	if valid {
		return active.SecretHash, "", nil
	}
	matchedID, err := s.matchRecoveryCode(ctx, s.store, rm, acc, code)
	if err != nil {
		return "", "", err
	}
	if matchedID != "" {
		return active.SecretHash, matchedID, nil
	}
	return "", "", s.recordPasswordFailureAndLockout(ctx, rm, acc, expectedPWHash, identifier, ip, ua, method, "invalid_totp", ErrInvalidTOTP, now)
}

func (s *AuthService) matchRecoveryCode(ctx context.Context, st storage.CredentialStore, rm domainid.Realm, acc domainid.Account, rawCode string) (string, error) {
	canonical, ok := canonicalRecoveryCode(rawCode)
	if !ok {
		return "", nil
	}
	domain := totpRecoveryDomain(rm.ID, acc.ID)
	payload := []byte(canonical)
	creds, err := st.ListCredentials(ctx, rm.ID, acc.ID, domainid.CredentialTypeTOTPRecovery)
	if err != nil {
		return "", err
	}
	var matchedID string
	for _, c := range creds {
		if c.RevokedAt != nil || c.SecretHash == "" {
			continue
		}
		if s.tokens.VerifySignature(domain, payload, c.SecretHash) && matchedID == "" {
			matchedID = c.ID
		}
	}
	return matchedID, nil
}

func (s *AuthService) redeemRecoveryCode(ctx context.Context, rm domainid.Realm, acc domainid.Account, rawCode string, now time.Time) (bool, error) {
	return s.redeemRecoveryCodeGuarded(ctx, rm, acc, rawCode, now, nil)
}

func (s *AuthService) redeemRecoveryCodeGuarded(ctx context.Context, rm domainid.Realm, acc domainid.Account, rawCode string, now time.Time, guard func(tx storage.Store, rm domainid.Realm) error) (bool, error) {
	canonical, ok := canonicalRecoveryCode(rawCode)
	if !ok {
		return false, nil
	}
	domain := totpRecoveryDomain(rm.ID, acc.ID)
	payload := []byte(canonical)

	var redeemed bool
	err := s.withAuditTx(ctx, func(tx storage.Store) error {
		latestRealm := rm
		if guard != nil {
			var rerr error
			latestRealm, rerr = tx.GetRealm(ctx, rm.ID)
			if rerr != nil {
				return rerr
			}
			if err := guard(tx, latestRealm); err != nil {
				return err
			}
		}
		current, err := lockAccountForLoginOnTx(ctx, tx, latestRealm.ID, acc)
		if err != nil {
			return err
		}
		if current.ID != acc.ID || accountAvailable(current, now) != nil {
			return nil
		}
		creds, err := tx.ListCredentials(ctx, latestRealm.ID, current.ID, domainid.CredentialTypeTOTPRecovery)
		if err != nil {
			return err
		}
		var matchedID string
		for _, c := range creds {
			if c.RevokedAt != nil || c.SecretHash == "" {
				continue
			}
			if s.tokens.VerifySignature(domain, payload, c.SecretHash) && matchedID == "" {
				matchedID = c.ID
			}
		}
		if matchedID == "" {
			return nil
		}
		if err := tx.DeleteCredential(ctx, rm.ID, matchedID); err != nil {
			if errors.Is(err, dompkg.ErrNotFound) {
				return nil
			}
			return err
		}
		redeemed = true
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      current.ID,
			ActorName:    current.DisplayName,
			ScopeID:      rm.RootScopeID,
			ResourceType: "credential",
			ResourceID:   matchedID,
			Action:       domainaudit.ActionTOTPRecoveryRedeem,
			Target:       current.ID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		})
	})
	if err != nil {
		return false, err
	}
	return redeemed, nil
}

func (s *AuthService) totpHashUnchanged(ctx context.Context, tx storage.Store, realmID, accountID, expectedTOTPHash string) bool {
	creds, err := tx.ListCredentials(ctx, realmID, accountID, domainid.CredentialTypeTOTP)
	if err != nil {
		return false
	}
	var activeHash string
	for _, c := range creds {
		if c.RevokedAt == nil && c.SecretHash != "" {
			activeHash = c.SecretHash
			break
		}
	}
	return activeHash == expectedTOTPHash
}

func canonicalRecoveryCode(raw string) (string, bool) {
	clean := totp.NormalizeRecoveryCode(raw)
	if len(clean) != 8 {
		return "", false
	}
	for i := range len(clean) {
		c := clean[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return "", false
		}
	}
	return clean[:4] + "-" + clean[4:], true
}
