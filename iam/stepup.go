package iam

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	domainid "github.com/fastabc/fastiam/domain/identity"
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
		return StepUpResult{}, fmt.Errorf("iam: action and target_id are required")
	}
	if s.ephemeral == nil {
		return StepUpResult{}, errors.New("iam: step-up ephemeral store unavailable")
	}
	now := s.now().UTC()
	rm, err := s.store.GetRealm(ctx, p.RealmID)
	if err != nil {
		return StepUpResult{}, err
	}
	sess, err := s.store.GetSession(ctx, rm.ID, p.SessionID)
	if err != nil || sess.AccountID != p.AccountID || sess.RevokedAt != nil || !sess.ExpiresAt.After(now) {
		return StepUpResult{}, ErrUnauthorized
	}
	acc, err := s.store.GetAccount(ctx, rm.ID, p.AccountID)
	if err != nil {
		return StepUpResult{}, err
	}
	if err := accountAvailable(acc, now); err != nil {
		return StepUpResult{}, err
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
			_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, acc.Email, in.IP, in.UserAgent, "stepup_totp", "invalid_totp")
			return StepUpResult{}, ErrInvalidTOTP
		}
		totpVerified = true

	case StepUpMethodPassword:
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
			_ = s.recordSimpleLoginFailure(ctx, rm.ID, acc.ID, acc.Email, in.IP, in.UserAgent, "stepup", "invalid_password")
			return StepUpResult{}, ErrInvalidCredentials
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
				redeemed, rerr := s.redeemRecoveryCode(ctx, rm, acc, code, now)
				if rerr != nil {
					return StepUpResult{}, rerr
				}
				if !redeemed {
					return StepUpResult{}, ErrInvalidTOTP
				}
			}
		}

	default:
		return StepUpResult{}, fmt.Errorf("iam: unsupported step-up method %q", in.Method)
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return StepUpResult{}, fmt.Errorf("iam: generate step-up proof: %w", err)
	}
	proof := base64.RawURLEncoding.EncodeToString(raw)
	digest := hashStepUpProof(proof)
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
	rawBytes, ok, err := s.ephemeral.GetAndDelete(ctx, stepUpNamespace, hashStepUpProof(proof))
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
	if !ctEqual(grant.SessionID, currentSessionID) ||
		!ctEqual(grant.RealmID, realmID) ||
		!ctEqual(grant.AccountID, accountID) ||
		!ctEqual(grant.Action, strings.TrimSpace(action)) ||
		!ctEqual(grant.TargetID, strings.TrimSpace(targetID)) {
		return ErrStepUpInvalid
	}
	if requireTOTP && !grant.TOTPVerified {
		return ErrStepUpTOTPRequired
	}
	return nil
}

func hashStepUpProof(proof string) string {
	sum := sha256.Sum256([]byte(proof))
	return hex.EncodeToString(sum[:])
}

func ctEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
