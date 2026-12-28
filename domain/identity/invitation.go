package identity

import (
	"time"
)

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
