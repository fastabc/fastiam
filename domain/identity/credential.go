package identity

import (
	"slices"
	"time"
)

// CredentialType classifies an authentication credential record.
type CredentialType string

const (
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

// Credential stores polymorphic authentication secrets partitioned by RealmID and AccountID.
type Credential struct {
	ID          string         `json:"id"`
	RealmID     string         `json:"realm_id"`
	AccountID   string         `json:"account_id"`
	Type        CredentialType `json:"type"`
	Name        string         `json:"name,omitempty"`
	Prefix      string         `json:"prefix,omitempty"`
	SecretHash  string         `json:"-"`
	ScopeID     string         `json:"scope_id,omitempty"`
	Permissions []string       `json:"permissions,omitempty"`
	ExpiresAt   *time.Time     `json:"expires_at,omitempty"`
	RevokedAt   *time.Time     `json:"revoked_at,omitempty"`
	LastUsedAt  *time.Time     `json:"last_used_at,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
}

// Clone returns a deep copy of Credential.
func (c Credential) Clone() Credential {
	c.Permissions = slices.Clone(c.Permissions)
	c.ExpiresAt = cloneTimePtr(c.ExpiresAt)
	c.RevokedAt = cloneTimePtr(c.RevokedAt)
	c.LastUsedAt = cloneTimePtr(c.LastUsedAt)
	return c
}

// PasswordReset stores a single-use hashed password reset proof for an Account in a Realm.
type PasswordReset struct {
	TokenHash string    `json:"-"`
	RealmID   string    `json:"realm_id"`
	AccountID string    `json:"account_id"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}
