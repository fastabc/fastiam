package identity

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// MFAMode specifies whether multi-factor authentication is disabled, optional, or mandatory for a Realm.
type MFAMode string

const (
	MFAModeOff      MFAMode = "off"
	MFAModeOptional MFAMode = "optional"
	MFAModeRequired MFAMode = "required"
)

// PasswordPolicy defines password complexity and brute-force lockout parameters for a Realm.
type PasswordPolicy struct {
	MinLength           int  `json:"min_length"`
	RequireUppercase    bool `json:"require_uppercase"`
	RequireLowercase    bool `json:"require_lowercase"`
	RequireDigit        bool `json:"require_digit"`
	RequireSpecial      bool `json:"require_special"`
	MaxFailedAttempts   int  `json:"max_failed_attempts"`
	LockDurationMinutes int  `json:"lock_duration_minutes"`
}

// DefaultPasswordPolicy returns the secure baseline password and lockout policy.
func DefaultPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{
		MinLength:           8,
		MaxFailedAttempts:   5,
		LockDurationMinutes: 15,
	}
}

// AuthPolicy defines local authentication, MFA, and self-registration rules for a Realm.
type AuthPolicy struct {
	ClientCredentialsEnabled bool           `json:"client_credentials_enabled"`
	PasswordLoginEnabled     bool           `json:"password_login_enabled"`
	PasswordPolicy           PasswordPolicy `json:"password_policy"`
	MFAMode                  MFAMode        `json:"mfa_mode"`
	SelfRegisterEnabled      bool           `json:"self_register_enabled"`
	DefaultRoleIDs           []string       `json:"default_role_ids,omitempty"`
	AllowProfileUsername     bool           `json:"allow_profile_username"`
}

// DefaultAuthPolicy returns a safe default AuthPolicy for a Realm.
func DefaultAuthPolicy() AuthPolicy {
	return AuthPolicy{
		PasswordLoginEnabled: true,
		PasswordPolicy:       DefaultPasswordPolicy(),
		MFAMode:              MFAModeOptional,
		SelfRegisterEnabled:  false,
		AllowProfileUsername: true,
	}
}

// Clone returns a deep copy of AuthPolicy.
func (p AuthPolicy) Clone() AuthPolicy {
	p.DefaultRoleIDs = slices.Clone(p.DefaultRoleIDs)
	return p
}

// SessionPolicy defines realm-isolated session lifetime and cookie attributes.
type SessionPolicy struct {
	TTLSeconds         int    `json:"ttl_seconds"`
	IdleTimeoutSeconds int    `json:"idle_timeout_seconds,omitempty"`
	CookieName         string `json:"cookie_name"`
	CookiePath         string `json:"cookie_path"`
}

// DefaultSessionPolicy returns a realm-isolated SessionPolicy with a normalized cookie path.
func DefaultSessionPolicy(realmID, basePath string) SessionPolicy {
	cleanBase := strings.TrimRight(strings.TrimSpace(basePath), "/")
	cookiePath := "/"
	if cleanBase != "" {
		if !strings.HasPrefix(cleanBase, "/") {
			cleanBase = "/" + cleanBase
		}
		cookiePath = cleanBase + "/"
	}
	id := strings.TrimSpace(realmID)
	if id == "" {
		id = SystemRealmID
	}
	return SessionPolicy{
		TTLSeconds: 86400,
		CookieName: "_iam_" + id + "_session",
		CookiePath: cookiePath,
	}
}

// Realm is a top-level isolated identity domain.
type Realm struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	System        bool              `json:"system"`
	Enabled       bool              `json:"enabled"`
	RootScopeID   string            `json:"root_scope_id"`
	Boundary      []string          `json:"boundary"`
	AuthPolicy    AuthPolicy        `json:"auth_policy"`
	SessionPolicy SessionPolicy     `json:"session_policy"`
	Metadata      map[string]string `json:"metadata,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// Clone returns a deep copy of Realm.
func (r Realm) Clone() Realm {
	r.Boundary = slices.Clone(r.Boundary)
	r.AuthPolicy = r.AuthPolicy.Clone()
	r.Metadata = maps.Clone(r.Metadata)
	return r
}
