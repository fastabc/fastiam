package identity

import (
	"maps"
	"time"
)

// AccountKind distinguishes human users from non-human service identities.
type AccountKind string

// AdminState is an administrator-set account state, independent of temporary lockouts and expiry.
type AdminState string

// EffectiveStatus describes an account's availability at a given instant.
type EffectiveStatus string

const (
	AccountKindHuman   AccountKind = "human"
	AccountKindService AccountKind = "service"

	AccountAdminEnabled         AdminState = "enabled"
	AccountAdminDisabled        AdminState = "disabled"
	AccountAdminLockedPermanent AdminState = "locked_permanent"

	AccountEffectiveActive          EffectiveStatus = "active"
	AccountEffectiveDisabled        EffectiveStatus = "disabled"
	AccountEffectiveLockedPermanent EffectiveStatus = "locked_permanent"
	AccountEffectiveTempLocked      EffectiveStatus = "temporarily_locked"
	AccountEffectiveExpired         EffectiveStatus = "expired"
)

// Valid reports whether v is a known AccountKind.
func (v AccountKind) Valid() bool {
	return v == AccountKindHuman || v == AccountKindService
}

// Valid reports whether v is a known AdminState.
func (v AdminState) Valid() bool {
	switch v {
	case AccountAdminEnabled, AccountAdminDisabled, AccountAdminLockedPermanent:
		return true
	default:
		return false
	}
}

// Valid reports whether v is a known EffectiveStatus.
func (v EffectiveStatus) Valid() bool {
	switch v {
	case AccountEffectiveActive, AccountEffectiveDisabled, AccountEffectiveLockedPermanent, AccountEffectiveTempLocked, AccountEffectiveExpired:
		return true
	default:
		return false
	}
}

// Account is a unified identity record strictly partitioned by RealmID.
type Account struct {
	ID                  string            `json:"id"`
	RealmID             string            `json:"realm_id"`
	Kind                AccountKind       `json:"kind"`
	Username            string            `json:"username,omitempty"`
	Email               string            `json:"email"`
	DisplayName         string            `json:"display_name"`
	AvatarURL           string            `json:"avatar_url,omitempty"`
	AdminState          AdminState        `json:"admin_state"`
	Attributes          map[string]string `json:"attributes,omitempty"`
	LastLoginAt         *time.Time        `json:"last_login_at,omitempty"`
	LastLoginIP         string            `json:"last_login_ip,omitempty"`
	LastLoginMethod     string            `json:"last_login_method,omitempty"`
	FailedLoginAttempts int               `json:"-"`
	LastLoginFailureAt  *time.Time        `json:"-"`
	LockedUntil         *time.Time        `json:"locked_until,omitempty"`
	ExpiresAt           *time.Time        `json:"expires_at,omitempty"`
	CreatedAt           time.Time         `json:"created_at"`
	UpdatedAt           time.Time         `json:"updated_at"`
}

// Clone returns a deep copy of Account.
func (a Account) Clone() Account {
	a.Attributes = maps.Clone(a.Attributes)
	a.LastLoginAt = cloneTimePtr(a.LastLoginAt)
	a.LastLoginFailureAt = cloneTimePtr(a.LastLoginFailureAt)
	a.LockedUntil = cloneTimePtr(a.LockedUntil)
	a.ExpiresAt = cloneTimePtr(a.ExpiresAt)
	return a
}

// EffectiveAdminState returns the canonical administrative state.
// Empty defaults to enabled for backward compatibility with uninitialized structs,
// while any unknown or corrupted non-empty state fails closed as disabled.
func (a Account) EffectiveAdminState() AdminState {
	switch a.AdminState {
	case "", AccountAdminEnabled:
		return AccountAdminEnabled
	case AccountAdminDisabled, AccountAdminLockedPermanent:
		return a.AdminState
	default:
		return AccountAdminDisabled
	}
}

// AccountAvailability is the unified point-in-time eligibility result shared by authentication and policy evaluation.
type AccountAvailability struct {
	Available       bool            `json:"available"`
	EffectiveStatus EffectiveStatus `json:"effective_status"`
	AdminState      AdminState      `json:"admin_state"`
	ReasonCode      string          `json:"reason_code,omitempty"`
	LockedUntil     *time.Time      `json:"locked_until,omitempty"`
	ExpiresAt       *time.Time      `json:"expires_at,omitempty"`
}

// EvaluateAccountAvailability deterministically evaluates whether acc is usable at timestamp now.
func EvaluateAccountAvailability(acc Account, now time.Time) AccountAvailability {
	adminState := acc.EffectiveAdminState()
	base := AccountAvailability{
		AdminState:  adminState,
		LockedUntil: cloneTimePtr(acc.LockedUntil),
		ExpiresAt:   cloneTimePtr(acc.ExpiresAt),
	}
	if adminState == AccountAdminDisabled {
		base.EffectiveStatus = AccountEffectiveDisabled
		base.ReasonCode = string(AccountEffectiveDisabled)
		return base
	}
	if adminState == AccountAdminLockedPermanent {
		base.EffectiveStatus = AccountEffectiveLockedPermanent
		base.ReasonCode = string(AccountEffectiveLockedPermanent)
		return base
	}
	if acc.ExpiresAt != nil && !now.Before(*acc.ExpiresAt) {
		base.EffectiveStatus = AccountEffectiveExpired
		base.ReasonCode = string(AccountEffectiveExpired)
		return base
	}
	if acc.LockedUntil != nil && now.Before(*acc.LockedUntil) {
		base.EffectiveStatus = AccountEffectiveTempLocked
		base.ReasonCode = string(AccountEffectiveTempLocked)
		return base
	}
	base.Available = true
	base.EffectiveStatus = AccountEffectiveActive
	return base
}

func cloneTimePtr(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
