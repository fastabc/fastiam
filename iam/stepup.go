package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

const (
	// StepUpHeader carries the single-use proof token issued by POST /auth/step-up.
	StepUpHeader = "X-FastIAM-Step-Up"
	// StepUpTTL bounds how long an unconsumed step-up proof remains valid.
	StepUpTTL = 5 * time.Minute

	// StepUpMethodPassword verifies the session account's local password (plus TOTP when active).
	StepUpMethodPassword = "password"
	// StepUpMethodTOTP verifies a live 6-digit TOTP MFA code directly on an active interactive session.
	StepUpMethodTOTP = "totp"

	stepUpNamespace = "stepup"
)

var (
	// ErrStepUpRequired indicates a high-risk action requires a recent step-up proof header.
	ErrStepUpRequired = errors.New("iam: step-up authentication required")
	// ErrStepUpTOTPRequired indicates an action requires a TOTP MFA-verified step-up proof.
	ErrStepUpTOTPRequired = errors.New("iam: totp mfa step-up verification required")
	// ErrStepUpInvalid indicates the supplied step-up proof is missing a binding match, expired, or already used.
	ErrStepUpInvalid = errors.New("iam: invalid or expired step-up proof")
)

// StepUpGrant binds a single-use step-up proof to session, realm, account, action, target, and MFA assurance.
type StepUpGrant struct {
	SessionID    string `json:"sid"`
	RealmID      string `json:"rid"`
	AccountID    string `json:"aid"`
	Action       string `json:"act"`
	TargetID     string `json:"tid"`
	TOTPVerified bool   `json:"totp,omitempty"`
}

// StepUpInput carries the caller's fresh credentials for issuing a step-up proof.
type StepUpInput struct {
	Principal    domainid.Principal
	Method       string // "" / "password" | "totp"
	Action       string
	TargetID     string
	Password     string
	TOTPCode     string
	RecoveryCode string
	IP           string
	UserAgent    string
}

// StepUpResult contains the newly issued single-use proof and its expiry.
type StepUpResult struct {
	Proof        string    `json:"proof"`
	ExpiresAt    time.Time `json:"expires_at"`
	Action       string    `json:"action"`
	TargetID     string    `json:"target_id"`
	Method       string    `json:"method"`
	TOTPVerified bool      `json:"totp_verified,omitempty"`
}

// IssueStepUpToken verifies an active interactive session principal using either
// password (+ TOTP when enrolled) or live TOTP MFA directly ("totp") and stores
// a single-use proof in the ephemeral store bound to the 5-tuple grant plus MFA assurance.
func (s *AuthService) IssueStepUpToken(ctx context.Context, in StepUpInput) (StepUpResult, error) {
	p := in.Principal
	action := strings.TrimSpace(in.Action)
	targetID := strings.TrimSpace(in.TargetID)
	if p.SessionID == "" || p.RealmID == "" || p.AccountID == "" || p.Ceiling != nil {
		return StepUpResult{}, ErrForbidden
	}
	if action == "" || targetID == "" {
		return StepUpResult{}, fmt.Errorf("%w: action and target_id are required", domain.ErrInvalid)
	}
	if s.ephemeral == nil {
		return StepUpResult{}, errors.New("iam: step-up ephemeral store unavailable")
	}
	now := s.now().UTC()
	rm, err := s.realms.Get(ctx, p.RealmID)
	if err != nil {
		return StepUpResult{}, err
	}
	acc, _, err := s.verifyActiveHumanSession(ctx, s.store, rm, p, now)
	if err != nil {
		return StepUpResult{}, err
	}
	rateKey := fmt.Sprintf("stepup:%s:%s", rm.ID, acc.ID)
	if s.loginRateLimit > 0 && s.limiter != nil {
		allowed, resetAt, err := s.limiter.Take(ctx, rateKey, s.loginRateLimit, s.loginRateWindow)
		if err != nil {
			return StepUpResult{}, err
		}
		if !allowed {
			_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, acc.Email, in.IP, in.UserAgent, "stepup", "rate_limited")
			return StepUpResult{}, RateLimitError{Retry: resetAt}
		}
	}

	method := strings.ToLower(strings.TrimSpace(in.Method))
	if method == "" {
		method = StepUpMethodPassword
	}

	var totpVerified bool
	switch method {
	case StepUpMethodTOTP:
		if rm.AuthPolicy.MFAMode == domainid.MFAModeOff {
			return StepUpResult{}, ErrMFADisabled
		}
		activeTOTP, hasTOTP, err := s.activeTOTPCredential(ctx, s.store, rm.ID, acc.ID)
		if err != nil {
			return StepUpResult{}, err
		}
		if !hasTOTP {
			return StepUpResult{}, ErrTOTPEnrollmentRequired
		}
		code := strings.TrimSpace(in.TOTPCode)
		if code == "" {
			return StepUpResult{}, ErrTOTPRequired
		}
		valid, err := s.verifyTOTPCredentialWithReplay(ctx, rm.ID, acc.ID, activeTOTP.SecretHash, code, now)
		if errors.Is(err, ErrTOTPReplayed) {
			return StepUpResult{}, ErrTOTPReplayed
		}
		if err != nil {
			return StepUpResult{}, err
		}
		if !valid {
			return StepUpResult{}, s.recordPasswordFailureAndLockout(ctx, rm, acc, "", acc.Email, in.IP, in.UserAgent, "stepup_totp", "invalid_totp", ErrInvalidTOTP, now)
		}
		totpVerified = true

	case StepUpMethodPassword:
		if !rm.AuthPolicy.PasswordLoginEnabled {
			return StepUpResult{}, ErrLocalPasswordDisabled
		}
		pwCreds, err := s.store.ListCredentials(ctx, rm.ID, acc.ID, domainid.CredentialTypePassword)
		if err != nil {
			return StepUpResult{}, err
		}
		var pwHash string
		for _, c := range pwCreds {
			if c.RevokedAt == nil && c.SecretHash != "" {
				pwHash = c.SecretHash
				break
			}
		}
		if pwHash == "" || !s.hasher.Verify(in.Password, pwHash) {
			return StepUpResult{}, s.recordPasswordFailureAndLockout(ctx, rm, acc, pwHash, acc.Email, in.IP, in.UserAgent, "stepup", "invalid_password", ErrInvalidCredentials, now)
		}
		activeTOTP, hasTOTP, err := s.activeTOTPCredential(ctx, s.store, rm.ID, acc.ID)
		if err != nil {
			return StepUpResult{}, err
		}
		if hasTOTP && rm.AuthPolicy.MFAMode != domainid.MFAModeOff {
			code := strings.TrimSpace(in.TOTPCode)
			if code == "" {
				code = strings.TrimSpace(in.RecoveryCode)
			}
			if code == "" {
				return StepUpResult{}, ErrTOTPRequired
			}
			valid, err := s.verifyTOTPCredentialWithReplay(ctx, rm.ID, acc.ID, activeTOTP.SecretHash, code, now)
			if errors.Is(err, ErrTOTPReplayed) {
				return StepUpResult{}, ErrTOTPReplayed
			}
			if err != nil {
				return StepUpResult{}, err
			}
			if valid {
				totpVerified = true
			} else {
				redeemed, rerr := s.redeemRecoveryCodeGuarded(ctx, rm, acc, code, now, func(tx storage.Store, latestRealm domainid.Realm) error {
					_, _, verr := s.verifyActiveHumanSession(ctx, tx, latestRealm, p, s.now().UTC())
					return verr
				})
				if rerr != nil {
					return StepUpResult{}, rerr
				}
				if !redeemed {
					return StepUpResult{}, s.recordPasswordFailureAndLockout(ctx, rm, acc, pwHash, acc.Email, in.IP, in.UserAgent, "stepup", "invalid_totp", ErrInvalidTOTP, now)
				}
			}
		}

	default:
		return StepUpResult{}, fmt.Errorf("%w: unsupported step-up method %q", domain.ErrInvalid, in.Method)
	}
	if s.limiter != nil {
		_ = s.limiter.Reset(ctx, rateKey)
	}

	proof, digest, err := s.tokens.Issue(s.tokenPolicy.StepUpPrefix(rm.ID), s.tokenPolicy.StepUpDomain(rm.ID, p.SessionID))
	if err != nil {
		return StepUpResult{}, fmt.Errorf("iam: generate step-up proof: %w", err)
	}
	grantBytes, err := json.Marshal(StepUpGrant{
		SessionID:    p.SessionID,
		RealmID:      rm.ID,
		AccountID:    acc.ID,
		Action:       action,
		TargetID:     targetID,
		TOTPVerified: totpVerified,
	})
	if err != nil {
		return StepUpResult{}, err
	}
	if err := s.ephemeral.Set(ctx, stepUpNamespace, digest, grantBytes, StepUpTTL); err != nil {
		return StepUpResult{}, fmt.Errorf("iam: persist step-up proof: %w", err)
	}
	return StepUpResult{
		Proof:        proof,
		ExpiresAt:    now.Add(StepUpTTL),
		Action:       action,
		TargetID:     targetID,
		Method:       method,
		TOTPVerified: totpVerified,
	}, nil
}

// ConsumeStepUpToken atomically reads and deletes a single-use step-up proof and
// verifies all 5 bound dimensions in constant time.
func (s *AuthService) ConsumeStepUpToken(ctx context.Context, currentSessionID, realmID, accountID, action, targetID, rawProof string) error {
	return s.consumeStepUpToken(ctx, currentSessionID, realmID, accountID, action, targetID, rawProof, false)
}

// ConsumeStepUpTokenTOTP atomically consumes a single-use step-up proof and
// requires that it was verified with a live TOTP MFA code (rejecting password-only
// or recovery-code proofs).
func (s *AuthService) ConsumeStepUpTokenTOTP(ctx context.Context, currentSessionID, realmID, accountID, action, targetID, rawProof string) error {
	return s.consumeStepUpToken(ctx, currentSessionID, realmID, accountID, action, targetID, rawProof, true)
}

func (s *AuthService) consumeStepUpToken(ctx context.Context, currentSessionID, realmID, accountID, action, targetID, rawProof string, requireTOTP bool) error {
	proof := strings.TrimSpace(rawProof)
	if proof == "" {
		if requireTOTP {
			return ErrStepUpTOTPRequired
		}
		return ErrStepUpRequired
	}
	if s.ephemeral == nil {
		return errors.New("iam: step-up ephemeral store unavailable")
	}
	if currentSessionID == "" || realmID == "" || accountID == "" || strings.TrimSpace(action) == "" || strings.TrimSpace(targetID) == "" {
		return ErrStepUpInvalid
	}
	digest, err := s.tokens.Hash(s.tokenPolicy.StepUpPrefix(realmID), s.tokenPolicy.StepUpDomain(realmID, currentSessionID), proof)
	if err != nil {
		return ErrStepUpInvalid
	}
	rawBytes, ok, err := s.ephemeral.GetAndDelete(ctx, stepUpNamespace, digest)
	if err != nil {
		return err
	}
	if !ok {
		return ErrStepUpInvalid
	}
	var grant StepUpGrant
	if err := json.Unmarshal(rawBytes, &grant); err != nil {
		return ErrStepUpInvalid
	}
	if !cryptox.ConstantTimeEqual(grant.SessionID, currentSessionID) ||
		!cryptox.ConstantTimeEqual(grant.RealmID, realmID) ||
		!cryptox.ConstantTimeEqual(grant.AccountID, accountID) ||
		!cryptox.ConstantTimeEqual(grant.Action, strings.TrimSpace(action)) ||
		!cryptox.ConstantTimeEqual(grant.TargetID, strings.TrimSpace(targetID)) {
		return ErrStepUpInvalid
	}
	if requireTOTP && !grant.TOTPVerified {
		return ErrStepUpTOTPRequired
	}
	return nil
}
