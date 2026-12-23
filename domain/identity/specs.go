package identity

import (
	"maps"
	"slices"
	"time"
)

// RealmSpec declares a business realm for trusted creation and declarative seeding.
type RealmSpec struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	Enabled       *bool             `json:"enabled,omitempty"`
	RootScopeID   string            `json:"root_scope_id"`
	Boundary      []string          `json:"boundary"`
	AuthPolicy    *AuthPolicy       `json:"auth_policy,omitempty"`
	SessionPolicy *SessionPolicy    `json:"session_policy,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// Clone detaches caller-owned policy objects, permission lists and metadata.
func (r RealmSpec) Clone() RealmSpec {
	r.Boundary = slices.Clone(r.Boundary)
	r.Metadata = maps.Clone(r.Metadata)
	if r.Enabled != nil {
		enabled := *r.Enabled
		r.Enabled = &enabled
	}
	if r.AuthPolicy != nil {
		p := r.AuthPolicy.Clone()
		r.AuthPolicy = &p
	}
	if r.SessionPolicy != nil {
		p := *r.SessionPolicy
		r.SessionPolicy = &p
	}
	return r
}

// ClientSpec declares a realm-scoped application client or a SPIFFE workload.
// RealmID is supplied by the trusted host or authorized HTTP route, never JSON.
type ClientSpec struct {
	RealmID            string                  `json:"-"`
	ClientCredentials  *ClientCredentialsGrant `json:"client_credentials,omitempty"`
	ID                 string                  `json:"id,omitempty"`
	Name               string                  `json:"name"`
	Description        string                  `json:"description,omitempty"`
	Kind               ClientKind              `json:"kind"`
	Enabled            *bool                   `json:"enabled,omitempty"`
	Public             bool                    `json:"public"`
	RequirePKCE        bool                    `json:"require_pkce"`
	RedirectURIs       []string                `json:"redirect_uris,omitempty"`
	AllowedScopes      []string                `json:"allowed_scopes,omitempty"`
	WorkloadSPIFFEURI  string                  `json:"workload_spiffe_uri,omitempty"`
	AllowedPermissions []string                `json:"allowed_permissions,omitempty"`
	Metadata           map[string]string       `json:"metadata,omitempty"`
}

// ServiceAccountSpec declares a non-human principal.
type ServiceAccountSpec struct {
	RealmID     string            `json:"realm_id"`
	ID          string            `json:"id,omitempty"`
	Email       string            `json:"email"`
	Username    string            `json:"username,omitempty"`
	DisplayName string            `json:"display_name,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
}

// TokenSpec specifies a Personal Access Token or service key ceiling.
type TokenSpec struct {
	RealmID     string
	AccountID   string
	Name        string
	ScopeID     string
	Permissions []string
	TTL         time.Duration
}

// InvitationSpec is the input for a realm- and scope-bound onboarding invitation.
type InvitationSpec struct {
	RealmID   string        `json:"realm_id"`
	ScopeID   string        `json:"scope_id"`
	Email     string        `json:"email,omitempty"`
	AccountID string        `json:"account_id,omitempty"`
	RoleID    string        `json:"role_id,omitempty"`
	MaxUses   int           `json:"max_uses,omitempty"`
	TTL       time.Duration `json:"ttl,omitempty"`
}

// LoginInput carries credentials and request context for interactive login.
type LoginInput struct {
	RealmID    string
	Identifier string
	Password   string `json:"-"`
	TOTPCode   string `json:"-"`
	IP         string
	UserAgent  string
	HTTPS      bool
}

// AuthResult is the transport-independent outcome of interactive login.
type AuthResult struct {
	Token   string  `json:"token"`
	Session Session `json:"session"`
	Account Account `json:"account"`
}
