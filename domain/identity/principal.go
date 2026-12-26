// Package identity defines pure identity domain models:
// realms, accounts, credentials, sessions, invitations, groups, OAuth/OIDC clients, IdPs, and principals.
package identity

import (
	"context"
	"slices"
)

const (
	// SystemRealmID is the built-in non-deletable administrative realm.
	SystemRealmID = "system"
	// SystemOwnerRoleID is the built-in super-administrator role in the system realm.
	SystemOwnerRoleID = "role_system_owner"
)

// CredentialCeiling restricts an existing grant for a scoped credential (PAT, service key, machine OAuth).
// It can never confer new access beyond the principal's underlying grants.
type CredentialCeiling struct {
	OwnerID     string   `json:"owner_id,omitempty"`
	ScopeID     string   `json:"scope_id,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	ExactScope  bool     `json:"exact_scope,omitempty"`
}

// Clone returns a deep copy of the CredentialCeiling.
func (c *CredentialCeiling) Clone() *CredentialCeiling {
	if c == nil {
		return nil
	}
	return &CredentialCeiling{
		OwnerID:     c.OwnerID,
		ScopeID:     c.ScopeID,
		Permissions: slices.Clone(c.Permissions),
		ExactScope:  c.ExactScope,
	}
}

// AuthenticatedCredentialKind distinguishes verified credential families without carrying secrets.
type AuthenticatedCredentialKind string

const (
	AuthenticatedSession           AuthenticatedCredentialKind = "session"
	AuthenticatedPAT               AuthenticatedCredentialKind = "pat"
	AuthenticatedServiceKey        AuthenticatedCredentialKind = "service_key"
	AuthenticatedClientCredentials AuthenticatedCredentialKind = "oauth_client_credentials"
)

// Principal is the immutable, transport-independent authenticated identity produced by the Identity Plane.
type Principal struct {
	Kind           AccountKind                 `json:"kind,omitempty"`
	CredentialKind AuthenticatedCredentialKind `json:"-"`
	CredentialID   string                      `json:"-"`
	RealmID        string                      `json:"realm_id"`
	AccountID      string                      `json:"account_id"`
	Username       string                      `json:"username,omitempty"`
	DisplayName    string                      `json:"display_name,omitempty"`
	Email          string                      `json:"email,omitempty"`
	AvatarURL      string                      `json:"avatar_url,omitempty"`
	ClientID       string                      `json:"client_id,omitempty"`
	SessionID      string                      `json:"session_id,omitempty"`
	BindingKey     string                      `json:"binding_key,omitempty"`
	Ceiling        *CredentialCeiling          `json:"ceiling,omitempty"`
}

// CeilingScopeID returns the credential ceiling scope if set, otherwise an empty string.
func (p Principal) CeilingScopeID() string {
	if p.Ceiling == nil {
		return ""
	}
	return p.Ceiling.ScopeID
}

// Clone returns a deep copy of Principal.
func (p Principal) Clone() Principal {
	p.Ceiling = p.Ceiling.Clone()
	return p
}

type principalContextKey struct{}

// WithPrincipal stores a deep copy of the authenticated Principal in ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p.Clone())
}

// PrincipalFrom retrieves a deep copy of the authenticated Principal from ctx.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	if !ok {
		return Principal{}, false
	}
	return p.Clone(), true
}
