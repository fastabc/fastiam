package identity

import (
	"maps"
	"slices"
	"time"
)

// IdPKind classifies an upstream authentication provider configured for a Realm.
type IdPKind string

const (
	IdPKindOIDC      IdPKind = "oidc"
	IdPKindGitHub    IdPKind = "github"
	IdPKindGoogle    IdPKind = "google"
	IdPKindMicrosoft IdPKind = "microsoft"
	IdPKindApple     IdPKind = "apple"
	IdPKindWeChat    IdPKind = "wechat"
	IdPKindQQ        IdPKind = "qq"
	IdPKindLDAP      IdPKind = "ldap"
)

// IdentityProvider configures an OAuth2/OIDC or LDAPv3 identity source scoped to a Realm.
type IdentityProvider struct {
	RealmID        string            `json:"realm_id"`
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Kind           IdPKind           `json:"kind"`
	Enabled        bool              `json:"enabled"`
	AutoRegister   bool              `json:"auto_register"`
	DefaultRoleIDs []string          `json:"default_role_ids,omitempty"`
	ConfigCipher   string            `json:"-"`
	PublicConfig   map[string]string `json:"public_config,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// Clone returns a deep copy of IdentityProvider.
func (p IdentityProvider) Clone() IdentityProvider {
	p.DefaultRoleIDs = slices.Clone(p.DefaultRoleIDs)
	p.PublicConfig = maps.Clone(p.PublicConfig)
	return p
}

// ExternalIdentity binds an external (provider_id, issuer, subject) tuple to an Account inside a Realm.
type ExternalIdentity struct {
	RealmID       string    `json:"realm_id"`
	ProviderID    string    `json:"provider_id"`
	Issuer        string    `json:"issuer"`
	Subject       string    `json:"subject"`
	AccountID     string    `json:"account_id"`
	Email         string    `json:"email,omitempty"`
	EmailVerified bool      `json:"email_verified,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}
