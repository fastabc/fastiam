package identity

import (
	"maps"
	"slices"
	"time"
)

// AccountKind distinguishes human users from non-human service identities.
type AccountKind string

// AdminState is an administrator-set account state, independent of temporary lockouts and expiry.
type AdminState string

// EffectiveStatus describes an account's availability at a given instant.
type EffectiveStatus string

// CredentialType classifies an authentication credential record.
type CredentialType string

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

	CredentialTypePassword     CredentialType = "password"
	CredentialTypeTOTP         CredentialType = "totp"
	CredentialTypeTOTPRecovery CredentialType = "totp_recovery"
	CredentialTypePAT          CredentialType = "pat"
	CredentialTypeServiceKey   CredentialType = "service_key"
)

// Valid reports whether v is a known CredentialType.
func (v CredentialType) Valid() bool {
	switch v {
	case CredentialTypePassword, CredentialTypeTOTP, CredentialTypeTOTPRecovery, CredentialTypePAT, CredentialTypeServiceKey:
		return true
	default:
		return false
	}
}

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

// Credential stores polymorphic authentication secrets partitioned by RealmID and AccountID.
type Credential struct {
	ID          string         `json:"id"`
	RealmID     string         `json:"realm_id"`
	AccountID   string         `json:"account_id"`
	Type        CredentialType `json:"type"`
	Name        string         `json:"name,omitempty"`
	Prefix      string     `json:"prefix,omitempty"`
	SecretHash  string     `json:"-"`
	ScopeID     string     `json:"scope_id,omitempty"`
	Permissions []string   `json:"permissions,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// Clone returns a deep copy of Credential.
func (c Credential) Clone() Credential {
	c.Permissions = slices.Clone(c.Permissions)
	c.ExpiresAt = cloneTimePtr(c.ExpiresAt)
	c.RevokedAt = cloneTimePtr(c.RevokedAt)
	c.LastUsedAt = cloneTimePtr(c.LastUsedAt)
	return c
}

// SessionGeo carries optional coarse geolocation metadata resolved from a session IP.
type SessionGeo struct {
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Region      string `json:"region,omitempty"`
	City        string `json:"city,omitempty"`
}

// Session represents an authenticated session strictly isolated to a single Realm.
type Session struct {
	ID         string     `json:"id"`
	RealmID    string     `json:"realm_id"`
	AccountID  string     `json:"account_id"`
	ClientID   string     `json:"client_id,omitempty"`
	BindingKey string     `json:"binding_key,omitempty"`
	TokenHash  string     `json:"-"`
	IP         string     `json:"ip,omitempty"`
	UserAgent  string     `json:"user_agent,omitempty"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Clone returns a deep copy of Session.
func (s Session) Clone() Session {
	s.LastSeenAt = cloneTimePtr(s.LastSeenAt)
	s.RevokedAt = cloneTimePtr(s.RevokedAt)
	return s
}

// PasswordReset stores a single-use hashed password reset proof for an Account in a Realm.
type PasswordReset struct {
	TokenHash string    `json:"-"`
	RealmID   string    `json:"realm_id"`
	AccountID string    `json:"account_id"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// InvitationStatus reflects the lifecycle state of an account invitation.
type InvitationStatus string

const (
	InvitationPending  InvitationStatus = "pending"
	InvitationAccepted InvitationStatus = "accepted"
	InvitationRevoked  InvitationStatus = "revoked"
	InvitationExpired  InvitationStatus = "expired"
)

// Invitation is a realm- and scope-bound registration/onboarding grant.
type Invitation struct {
	ID         string           `json:"id"`
	RealmID    string           `json:"realm_id"`
	ScopeID    string           `json:"scope_id"`
	Email      string           `json:"email,omitempty"`
	AccountID  string           `json:"account_id,omitempty"`
	RoleID     string           `json:"role_id,omitempty"`
	RoleDigest string           `json:"-"`
	TokenHash  string           `json:"-"`
	InvitedBy  string           `json:"invited_by"`
	MaxUses    int              `json:"max_uses"`
	UsedCount  int              `json:"used_count"`
	Status     InvitationStatus `json:"status"`
	IssuedAt   time.Time        `json:"issued_at"`
	ExpiresAt  time.Time        `json:"expires_at"`
	RevokedAt  *time.Time       `json:"revoked_at,omitempty"`
}

// StatusAt evaluates the effective InvitationStatus at the given timestamp.
func (i Invitation) StatusAt(now time.Time) InvitationStatus {
	if i.Status == InvitationPending && !now.Before(i.ExpiresAt) {
		return InvitationExpired
	}
	return i.Status
}

// Clone returns a deep copy of Invitation.
func (i Invitation) Clone() Invitation {
	i.RevokedAt = cloneTimePtr(i.RevokedAt)
	return i
}

// Group is a realm-scoped, optionally nested collection of accounts attached to a ScopeNode.
type Group struct {
	ID          string    `json:"id"`
	RealmID     string    `json:"realm_id"`
	ScopeID     string    `json:"scope_id"`
	ParentID    string    `json:"parent_id,omitempty"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	MemberIDs   []string  `json:"member_ids,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Clone returns a deep copy of Group.
func (g Group) Clone() Group {
	g.MemberIDs = slices.Clone(g.MemberIDs)
	return g
}

func cloneTimePtr(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
