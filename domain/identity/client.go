package identity

import (
	"maps"
	"slices"
	"time"
)

// ClientKind classifies an application registered within a Realm.
type ClientKind string

const (
	ClientKindWeb     ClientKind = "web"
	ClientKindSPA     ClientKind = "spa"
	ClientKindService ClientKind = "service"
	ClientKindM2M     ClientKind = "m2m"
)

// ClientCredentialsGrant binds a confidential service client to an audience,
// scope, and service account. Permissions narrow, but never confer, that account's RBAC.
type ClientCredentialsGrant struct {
	TenantID         string   `json:"tenant_id,omitempty"`
	SiteID           string   `json:"site_id,omitempty"`
	Audience         string   `json:"audience,omitempty"`
	ScopeID          string   `json:"scope_id,omitempty"`
	ServiceAccountID string   `json:"service_account_id"`
	Permissions      []string `json:"permissions"`
}

func (g *ClientCredentialsGrant) Clone() *ClientCredentialsGrant {
	if g == nil {
		return nil
	}
	cp := *g
	cp.Permissions = slices.Clone(g.Permissions)
	return &cp
}

// OAuthResource identifies the exact HTTPS resource server and scope
// to which an opaque access token may be presented.
type OAuthResource struct {
	SiteModule    string    `json:"site_module,omitempty"`
	TenantID      string    `json:"tenant_id,omitempty"`
	SiteID        string    `json:"site_id,omitempty"`
	Audience      string    `json:"audience,omitempty"`
	Origin        string    `json:"origin"`
	Path          string    `json:"path"`
	ScopeID       string    `json:"scope_id"`
	RouteRevision int64     `json:"route_revision,omitempty"`
	VerifiedAt    time.Time `json:"verified_at"`
}

// Client unifies OAuth2/OIDC clients and mTLS SPIFFE PDP workloads under a single Realm-scoped entity.
type Client struct {
	ClientCredentials  *ClientCredentialsGrant `json:"client_credentials,omitempty"`
	ID                 string                  `json:"id"`
	RealmID            string                  `json:"realm_id"`
	Name               string                  `json:"name"`
	Description        string                  `json:"description,omitempty"`
	Kind               ClientKind              `json:"kind"`
	Enabled            bool                    `json:"enabled"`
	Public             bool                    `json:"public"`
	RequirePKCE        bool                    `json:"require_pkce"`
	SecretHash         string                  `json:"-"`
	RedirectURIs       []string                `json:"redirect_uris,omitempty"`
	AllowedScopes      []string                `json:"allowed_scopes,omitempty"`
	WorkloadSPIFFEURI  string                  `json:"workload_spiffe_uri,omitempty"`
	AllowedPermissions []string                `json:"allowed_permissions,omitempty"`
	Metadata           map[string]string       `json:"metadata,omitempty"`
	Revision           int64                   `json:"revision"`
	CreatedAt          time.Time               `json:"created_at"`
	UpdatedAt          time.Time               `json:"updated_at"`
}

// Clone returns a deep copy of Client.
func (c Client) Clone() Client {
	c.ClientCredentials = c.ClientCredentials.Clone()
	c.RedirectURIs = slices.Clone(c.RedirectURIs)
	c.AllowedScopes = slices.Clone(c.AllowedScopes)
	c.AllowedPermissions = slices.Clone(c.AllowedPermissions)
	c.Metadata = maps.Clone(c.Metadata)
	return c
}

// OAuthAuthCode stores a short-lived single-use OAuth2/OIDC authorization code issued by a Realm IdP.
type OAuthAuthCode struct {
	CodeHash            string    `json:"-"`
	RealmID             string    `json:"realm_id"`
	ClientID            string    `json:"client_id"`
	AccountID           string    `json:"account_id"`
	RedirectURI         string    `json:"redirect_uri"`
	Scope               string    `json:"scope,omitempty"`
	Nonce               string    `json:"nonce,omitempty"`
	CodeChallenge       string    `json:"code_challenge,omitempty"`
	CodeChallengeMethod string    `json:"code_challenge_method,omitempty"`
	ClientRevision      int64     `json:"client_revision"`
	ExpiresAt           time.Time `json:"expires_at"`
	CreatedAt           time.Time `json:"created_at"`
}

// OAuthAccessToken stores an issued OAuth2/OIDC access token bound to a Realm and Client.
type OAuthAccessToken struct {
	Audience       *OAuthResource `json:"audience,omitempty"`
	TokenHash      string         `json:"-"`
	RealmID        string         `json:"realm_id"`
	ClientID       string         `json:"client_id"`
	AccountID      string         `json:"account_id"`
	Scope          string         `json:"scope,omitempty"`
	ClientRevision int64          `json:"client_revision"`
	ExpiresAt      time.Time      `json:"expires_at"`
	RevokedAt      *time.Time     `json:"revoked_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

// Clone returns a deep copy of OAuthAccessToken.
func (t OAuthAccessToken) Clone() OAuthAccessToken {
	if t.Audience != nil {
		a := *t.Audience
		t.Audience = &a
	}
	t.RevokedAt = cloneTimePtr(t.RevokedAt)
	return t
}
