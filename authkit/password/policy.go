package password

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MinPolicyLength is the lowest permissible minimum password length after normalization.
	MinPolicyLength = 6
	// MaxPolicyLength is the highest permissible minimum password length after normalization.
	MaxPolicyLength = 128
	// MaxPasswordBytes bounds accepted plaintext password byte length.
	MaxPasswordBytes = 1024
)

// ErrInvalidPassword is wrapped by Policy.Validate whenever a password fails policy checks.
var ErrInvalidPassword = errors.New("password: does not meet policy requirements")

// Policy defines password strength and brute-force lockout parameters for a Realm.
type Policy struct {
	MinLength           int  `json:"min_length"`
	RequireUppercase    bool `json:"require_uppercase"`
	RequireLowercase    bool `json:"require_lowercase"`
	RequireDigit        bool `json:"require_digit"`
	RequireSpecial      bool `json:"require_special"`
	MaxFailedAttempts   int  `json:"max_failed_attempts"`
	LockDurationMinutes int  `json:"lock_duration_minutes"`
}

// DefaultPolicy returns the baseline password and lockout policy.
func DefaultPolicy() Policy {
	return Policy{
		MinLength:           8,
		MaxFailedAttempts:   5,
		LockDurationMinutes: 15,
	}
}

// Normalized clamps policy fields into safe operational bounds.
func (p Policy) Normalized() Policy {
	if p.MinLength < MinPolicyLength {
		p.MinLength = MinPolicyLength
	}
	if p.MinLength > MaxPolicyLength {
		p.MinLength = MaxPolicyLength
	}
	if p.MaxFailedAttempts < 0 {
		p.MaxFailedAttempts = 0
	}
	if p.LockDurationMinutes <= 0 {
		p.LockDurationMinutes = 15
	}
	return p
}

// LockDuration returns the normalized lockout duration.
func (p Policy) LockDuration() time.Duration {
	return time.Duration(p.Normalized().LockDurationMinutes) * time.Minute
}

// Validate enforces the normalized password policy and wraps ErrInvalidPassword on failure.
func (p Policy) Validate(pw string) error {
	pol := p.Normalized()
	if len(pw) > MaxPasswordBytes {
		return fmt.Errorf("%w: must not exceed %d bytes", ErrInvalidPassword, MaxPasswordBytes)
	}
	if strings.ContainsRune(pw, 0) {
		return fmt.Errorf("%w: must not contain NUL bytes", ErrInvalidPassword)
	}
	trimmed := strings.TrimSpace(pw)
	if utf8.RuneCountInString(trimmed) < pol.MinLength {
		return fmt.Errorf("%w: must be at least %d characters", ErrInvalidPassword, pol.MinLength)
	}
	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSpecial = true
		}
	}
	if pol.RequireUppercase && !hasUpper {
		return fmt.Errorf("%w: must include an uppercase letter", ErrInvalidPassword)
	}
	if pol.RequireLowercase && !hasLower {
		return fmt.Errorf("%w: must include a lowercase letter", ErrInvalidPassword)
	}
	if pol.RequireDigit && !hasDigit {
		return fmt.Errorf("%w: must include a digit", ErrInvalidPassword)
	}
	if pol.RequireSpecial && !hasSpecial {
		return fmt.Errorf("%w: must include a special character", ErrInvalidPassword)
	}
	return nil
}
