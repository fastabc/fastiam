package gormstore

import (
	"encoding/json"
	"fmt"
	"time"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

const (
	authTokenKindPasswordReset = "password_reset"
	authTokenKindOAuthCode     = "oauth_code"
	authTokenKindOAuthToken    = "oauth_token"

	sysKeyPolicyVersion = "meta:policy_version"
)

// None of the 18 models implement TableName() so GORM delegates table resolution
// to each Store instance's prefixNamer.

// Group 1: Realms
type realmModel struct {
	ID                string `gorm:"primaryKey;size:64"`
	Name              string `gorm:"size:255;not null"`
	Description       string `gorm:"type:text;not null"`
	System            bool   `gorm:"not null;default:false"`
	Enabled           bool   `gorm:"not null"`
	RootScopeID       string `gorm:"size:128;not null"`
	BoundaryJSON      string `gorm:"type:text;not null"`
	AuthPolicyJSON    string `gorm:"type:text;not null"`
	SessionPolicyJSON string `gorm:"type:text;not null"`
	MetadataJSON      string `gorm:"type:text;not null"`
	RetiredAt         *time.Time
	CreatedAt         time.Time `gorm:"not null"`
	UpdatedAt         time.Time `gorm:"not null"`
}

// Group 2: Clients & Short-Lived Auth Tokens
type clientModel struct {
	ClientCredentialsJSON  *string   `gorm:"type:text"`
	RealmID                string    `gorm:"primaryKey;size:64"`
	ID                     string    `gorm:"primaryKey;size:128"`
	Name                   string    `gorm:"size:255;not null"`
	Description            string    `gorm:"type:text;not null"`
	Kind                   string    `gorm:"size:32;not null"`
	Enabled                bool      `gorm:"not null"`
	Public                 bool      `gorm:"not null;default:false"`
	RequirePKCE            bool      `gorm:"not null"`
	SecretHash             string    `gorm:"size:512;not null;default:''"`
	RedirectURIsJSON       string    `gorm:"type:text;not null"`
	AllowedScopesJSON      string    `gorm:"type:text;not null"`
	WorkloadSPIFFEURI      *string   `gorm:"size:512"`
	AllowedPermissionsJSON string    `gorm:"type:text;not null"`
	MetadataJSON           string    `gorm:"type:text;not null"`
	Revision               int64     `gorm:"not null;default:1"`
	CreatedAt              time.Time `gorm:"not null"`
	UpdatedAt              time.Time `gorm:"not null"`
}

type authTokenModel struct {
	TokenHash   string    `gorm:"primaryKey;size:128"`
	Kind        string    `gorm:"primaryKey;size:32"`
	RealmID     string    `gorm:"size:64;not null"`
	AccountID   string    `gorm:"size:128;not null"`
	ClientID    string    `gorm:"size:128;not null;default:''"`
	PayloadJSON string    `gorm:"type:text;not null"`
	ExpiresAt   time.Time `gorm:"not null"`
	RevokedAt   *time.Time
	CreatedAt   time.Time `gorm:"not null"`
}

type oauthAuthCodePayload struct {
	RedirectURI         string `json:"redirect_uri,omitempty"`
	Scope               string `json:"scope,omitempty"`
	Nonce               string `json:"nonce,omitempty"`
	CodeChallenge       string `json:"code_challenge,omitempty"`
	CodeChallengeMethod string `json:"code_challenge_method,omitempty"`
	ClientRevision      int64  `json:"client_revision,omitempty"`
}

type oauthAccessTokenPayload struct {
	Audience       *domainid.OAuthResource `json:"audience,omitempty"`
	Scope          string                  `json:"scope,omitempty"`
	ClientRevision int64                   `json:"client_revision,omitempty"`
}

// Group 3: Identity Providers
type identityProviderModel struct {
	RealmID            string    `gorm:"primaryKey;size:64"`
	ID                 string    `gorm:"primaryKey;size:128"`
	Name               string    `gorm:"size:255;not null"`
	Kind               string    `gorm:"size:32;not null"`
	Enabled            bool      `gorm:"not null"`
	AutoRegister       bool      `gorm:"not null;default:false"`
	DefaultRoleIDsJSON string    `gorm:"type:text;not null"`
	ConfigCipher       string    `gorm:"type:text;not null"`
	PublicConfigJSON   string    `gorm:"type:text;not null"`
	CreatedAt          time.Time `gorm:"not null"`
	UpdatedAt          time.Time `gorm:"not null"`
}

// Group 4: Accounts
type accountModel struct {
	ID                  string  `gorm:"primaryKey;size:128"`
	RealmID             string  `gorm:"size:64;not null"`
	Kind                string  `gorm:"size:32;not null"`
	Username            *string `gorm:"size:128"`
	Email               string  `gorm:"size:255;not null"`
	DisplayName         string  `gorm:"size:255;not null"`
	AvatarURL           string  `gorm:"size:512;not null;default:''"`
	AdminState          string  `gorm:"size:24;not null;default:'enabled'"`
	AttributesJSON      string  `gorm:"type:text;not null"`
	LastLoginAt         *time.Time
	LastLoginIP         string `gorm:"size:128;not null;default:''"`
	LastLoginMethod     string `gorm:"size:64;not null;default:''"`
	FailedLoginAttempts int    `gorm:"not null;default:0"`
	LastLoginFailureAt  *time.Time
	LockedUntil         *time.Time
	ExpiresAt           *time.Time
	CreatedAt           time.Time `gorm:"not null"`
	UpdatedAt           time.Time `gorm:"not null"`
}

// Group 5: Polymorphic Credentials
type credentialModel struct {
	ID              string  `gorm:"primaryKey;size:128"`
	RealmID         string  `gorm:"size:64;not null"`
	AccountID       string  `gorm:"size:128;not null"`
	Type            string  `gorm:"size:32;not null"`
	Name            string  `gorm:"size:255;not null;default:''"`
	Prefix          string  `gorm:"size:64;not null;default:''"`
	SecretHash      string  `gorm:"type:text;not null"`
	TokenLookupHash *string `gorm:"size:160"`
	ScopeID         string  `gorm:"size:128;not null;default:''"`
	PermissionsJSON string  `gorm:"type:text;not null"`
	ExpiresAt       *time.Time
	RevokedAt       *time.Time
	LastUsedAt      *time.Time
	CreatedAt       time.Time `gorm:"not null"`
}

// Group 6: External Identities (SHA-256 PK enforces case-sensitive uniqueness on all collations)
type externalIdentityModel struct {
	ID            string    `gorm:"primaryKey;size:64"`
	RealmID       string    `gorm:"size:64;not null"`
	ProviderID    string    `gorm:"size:128;not null"`
	Issuer        string    `gorm:"size:255;not null"`
	Subject       string    `gorm:"size:255;not null"`
	AccountID     string    `gorm:"size:128;not null"`
	Email         string    `gorm:"size:255;not null;default:''"`
	EmailVerified bool      `gorm:"not null;default:false"`
	CreatedAt     time.Time `gorm:"not null"`
}

// Group 7: Sessions
type sessionModel struct {
	ID         string `gorm:"primaryKey;size:128"`
	RealmID    string `gorm:"size:64;not null"`
	AccountID  string `gorm:"size:128;not null"`
	ClientID   string `gorm:"size:128;not null;default:''"`
	BindingKey string `gorm:"size:160;not null;default:''"`
	TokenHash  string `gorm:"size:128;not null"`
	IP         string `gorm:"size:128;not null;default:''"`
	UserAgent  string `gorm:"size:512;not null;default:''"`
	LastSeenAt *time.Time
	ExpiresAt  time.Time `gorm:"not null"`
	RevokedAt  *time.Time
	CreatedAt  time.Time `gorm:"not null"`
}

// Group 8: Invitations
type invitationModel struct {
	ID         string                    `gorm:"primaryKey;size:128"`
	RealmID    string                    `gorm:"size:64;not null"`
	ScopeID    string                    `gorm:"size:128;not null"`
	Email      string                    `gorm:"size:255;not null;default:''"`
	AccountID  string                    `gorm:"size:128;not null;default:''"`
	RoleID     string                    `gorm:"size:128;not null;default:''"`
	RoleDigest string                    `gorm:"size:128;not null;default:''"`
	TokenHash  string                    `gorm:"size:128;not null"`
	InvitedBy  string                    `gorm:"size:128;not null"`
	MaxUses    int                       `gorm:"not null"`
	UsedCount  int                       `gorm:"not null"`
	Status     domainid.InvitationStatus `gorm:"size:32;not null"`
	IssuedAt   time.Time                 `gorm:"not null"`
	ExpiresAt  time.Time                 `gorm:"not null"`
	RevokedAt  *time.Time
}

// Group 9: Typed Scope Tree
type scopeNodeModel struct {
	ID             string `gorm:"primaryKey;size:128"`
	ParentID       string `gorm:"size:128;not null;default:''"`
	Path           string `gorm:"size:700;not null"`
	Depth          int    `gorm:"not null"`
	Kind           string `gorm:"size:64;not null"`
	Slug           string `gorm:"size:128;not null"`
	Name           string `gorm:"size:255;not null"`
	BoundaryJSON   string `gorm:"type:text;not null"`
	OwnerID        string `gorm:"size:128;not null;default:''"`
	AttributesJSON string `gorm:"type:text;not null"`
	DeletedAtEpoch int64  `gorm:"not null;default:0"`
	DeletedAt      *time.Time
	CreatedAt      time.Time `gorm:"not null"`
	UpdatedAt      time.Time `gorm:"not null"`
}

// Group 10: Groups & Memberships
type groupModel struct {
	ID          string    `gorm:"primaryKey;size:128"`
	RealmID     string    `gorm:"size:64;not null"`
	ScopeID     string    `gorm:"size:128;not null"`
	ParentID    string    `gorm:"size:128;not null;default:''"`
	Name        string    `gorm:"size:255;not null"`
	Description string    `gorm:"type:text;not null"`
	CreatedAt   time.Time `gorm:"not null"`
	UpdatedAt   time.Time `gorm:"not null"`
}

type groupMemberModel struct {
	GroupID   string    `gorm:"primaryKey;size:128"`
	AccountID string    `gorm:"primaryKey;size:128"`
	CreatedAt time.Time `gorm:"not null"`
}

// Group 11: Policy Roles, Bindings, and Resource Grants
type policyRoleModel struct {
	ID                    string    `gorm:"primaryKey;size:128"`
	RealmID               string    `gorm:"size:64;not null;default:''"`
	ScopeID               string    `gorm:"size:128;not null"`
	SystemRealmOnly       bool      `gorm:"not null;default:false"`
	AllowedScopeKindsJSON string    `gorm:"type:text;not null"`
	Name                  string    `gorm:"size:255;not null"`
	Description           string    `gorm:"type:text;not null"`
	BuiltIn               bool      `gorm:"not null;default:false"`
	InheritsFrom          string    `gorm:"size:128;not null;default:''"`
	RulesJSON             string    `gorm:"type:text;not null"`
	ConditionJSON         string    `gorm:"type:text;not null"`
	CreatedAt             time.Time `gorm:"not null"`
	UpdatedAt             time.Time `gorm:"not null"`
}

type policyBindingModel struct {
	ID          string `gorm:"primaryKey;size:128"`
	ScopeID     string `gorm:"size:128;not null"`
	RealmID     string `gorm:"size:64;not null"`
	SubjectType string `gorm:"size:32;not null"`
	SubjectID   string `gorm:"size:128;not null"`
	RoleID      string `gorm:"size:128;not null"`
	Inheritable bool   `gorm:"not null;default:false"`
	StartsAt    *time.Time
	ExpiresAt   *time.Time
	Reason      string    `gorm:"type:text;not null"`
	CreatedAt   time.Time `gorm:"not null"`
}

type resourceGrantModel struct {
	ID             string  `gorm:"primaryKey;size:128"`
	ScopeID        string  `gorm:"size:128;not null"`
	RealmID        string  `gorm:"size:64;not null"`
	ResourceType   string  `gorm:"size:64;not null"`
	ResourceID     string  `gorm:"size:191;not null"`
	SubjectType    string  `gorm:"size:32;not null"`
	SubjectID      string  `gorm:"size:128;not null"`
	Action         string  `gorm:"size:128;not null"`
	Effect         string  `gorm:"size:16;not null"`
	ConstraintJSON *string `gorm:"type:text"`
	StartsAt       *time.Time
	ExpiresAt      *time.Time
	Reason         string    `gorm:"type:text;not null"`
	CreatedAt      time.Time `gorm:"not null"`
}

// Group 12: Audit Events, Login Events, System KV
type auditEventModel struct {
	ID           string              `gorm:"primaryKey;size:128"`
	OccurredAt   time.Time           `gorm:"not null"`
	RealmID      string              `gorm:"size:64;not null"`
	ActorID      string              `gorm:"size:128;not null"`
	ActorName    string              `gorm:"size:255;not null"`
	IP           string              `gorm:"size:128;not null;default:''"`
	RequestID    string              `gorm:"size:128;not null;default:''"`
	ScopeID      string              `gorm:"size:128;not null"`
	ResourceType string              `gorm:"size:64;not null;default:''"`
	ResourceID   string              `gorm:"size:128;not null;default:''"`
	Action       string              `gorm:"size:128;not null"`
	Target       string              `gorm:"size:255;not null;default:''"`
	Result       domainaudit.Outcome `gorm:"size:32;not null"`
	BeforeJSON   string              `gorm:"type:text;not null"`
	AfterJSON    string              `gorm:"type:text;not null"`
}

type loginEventModel struct {
	ID            string                   `gorm:"primaryKey;size:128"`
	RealmID       string                   `gorm:"size:64;not null"`
	AccountID     string                   `gorm:"size:128;not null;default:''"`
	SessionID     string                   `gorm:"size:128;not null;default:''"`
	Identifier    string                   `gorm:"size:255;not null;default:''"`
	OccurredAt    time.Time                `gorm:"not null"`
	IP            string                   `gorm:"size:128;not null;default:''"`
	Method        string                   `gorm:"size:32;not null"`
	Result        domainaudit.LoginOutcome `gorm:"size:32;not null"`
	FailureReason string                   `gorm:"size:128;not null;default:''"`
	UserAgent     string                   `gorm:"size:512;not null;default:''"`
}

type sysKVModel struct {
	Key       string    `gorm:"primaryKey;size:128"`
	IntVal    int64     `gorm:"not null;default:0"`
	ValueJSON string    `gorm:"type:text;not null"`
	UpdatedAt time.Time `gorm:"not null"`
}

// --- Converters (fail-closed on corrupt JSON) ---

func toRealm(m realmModel) (domainid.Realm, error) {
	r := domainid.Realm{
		ID:          m.ID,
		Name:        m.Name,
		Description: m.Description,
		System:      m.System,
		Enabled:     m.Enabled,
		RootScopeID: m.RootScopeID,
		CreatedAt:   m.CreatedAt,
		UpdatedAt:   m.UpdatedAt,
	}
	if err := unmarshalJSONStrict("realms.boundary_json", m.BoundaryJSON, &r.Boundary); err != nil {
		return domainid.Realm{}, err
	}
	if err := unmarshalJSONStrict("realms.auth_policy_json", m.AuthPolicyJSON, &r.AuthPolicy); err != nil {
		return domainid.Realm{}, err
	}
	if err := unmarshalJSONStrict("realms.session_policy_json", m.SessionPolicyJSON, &r.SessionPolicy); err != nil {
		return domainid.Realm{}, err
	}
	if err := unmarshalJSONStrict("realms.metadata_json", m.MetadataJSON, &r.Metadata); err != nil {
		return domainid.Realm{}, err
	}
	return r, nil
}

func toClient(m clientModel) (domainid.Client, error) {
	c := domainid.Client{
		ID:                m.ID,
		RealmID:           m.RealmID,
		Name:              m.Name,
		Description:       m.Description,
		Kind:              domainid.ClientKind(m.Kind),
		Enabled:           m.Enabled,
		Public:            m.Public,
		RequirePKCE:       m.RequirePKCE,
		SecretHash:        m.SecretHash,
		WorkloadSPIFFEURI: derefString(m.WorkloadSPIFFEURI),
		Revision:          m.Revision,
		CreatedAt:         m.CreatedAt,
		UpdatedAt:         m.UpdatedAt,
	}
	if err := unmarshalJSONStrict("clients.redirect_uris_json", m.RedirectURIsJSON, &c.RedirectURIs); err != nil {
		return domainid.Client{}, err
	}
	if err := unmarshalJSONStrict("clients.allowed_scopes_json", m.AllowedScopesJSON, &c.AllowedScopes); err != nil {
		return domainid.Client{}, err
	}
	if err := unmarshalJSONStrict("clients.allowed_permissions_json", m.AllowedPermissionsJSON, &c.AllowedPermissions); err != nil {
		return domainid.Client{}, err
	}
	if m.ClientCredentialsJSON != nil {
		if err := unmarshalJSONStrict("clients.client_credentials_json", *m.ClientCredentialsJSON, &c.ClientCredentials); err != nil {
			return domainid.Client{}, err
		}
	}
	if err := unmarshalJSONStrict("clients.metadata_json", m.MetadataJSON, &c.Metadata); err != nil {
		return domainid.Client{}, err
	}
	return c, nil
}

func toIdentityProvider(m identityProviderModel) (domainid.IdentityProvider, error) {
	p := domainid.IdentityProvider{
		RealmID:      m.RealmID,
		ID:           m.ID,
		Name:         m.Name,
		Kind:         domainid.IdPKind(m.Kind),
		Enabled:      m.Enabled,
		AutoRegister: m.AutoRegister,
		ConfigCipher: m.ConfigCipher,
		CreatedAt:    m.CreatedAt,
		UpdatedAt:    m.UpdatedAt,
	}
	if err := unmarshalJSONStrict("identity_providers.default_role_ids_json", m.DefaultRoleIDsJSON, &p.DefaultRoleIDs); err != nil {
		return domainid.IdentityProvider{}, err
	}
	if err := unmarshalJSONStrict("identity_providers.public_config_json", m.PublicConfigJSON, &p.PublicConfig); err != nil {
		return domainid.IdentityProvider{}, err
	}
	return p, nil
}

func toAccount(m accountModel) (domainid.Account, error) {
	a := domainid.Account{
		ID:                  m.ID,
		RealmID:             m.RealmID,
		Kind:                domainid.AccountKind(m.Kind),
		Username:            derefString(m.Username),
		Email:               m.Email,
		DisplayName:         m.DisplayName,
		AvatarURL:           m.AvatarURL,
		AdminState:          domainid.AdminState(m.AdminState),
		LastLoginAt:         m.LastLoginAt,
		LastLoginIP:         m.LastLoginIP,
		LastLoginMethod:     m.LastLoginMethod,
		FailedLoginAttempts: m.FailedLoginAttempts,
		LastLoginFailureAt:  m.LastLoginFailureAt,
		LockedUntil:         m.LockedUntil,
		ExpiresAt:           m.ExpiresAt,
		CreatedAt:           m.CreatedAt,
		UpdatedAt:           m.UpdatedAt,
	}
	if err := unmarshalJSONStrict("accounts.attributes_json", m.AttributesJSON, &a.Attributes); err != nil {
		return domainid.Account{}, err
	}
	return a, nil
}

func toCredential(m credentialModel) (domainid.Credential, error) {
	c := domainid.Credential{
		ID:         m.ID,
		RealmID:    m.RealmID,
		AccountID:  m.AccountID,
		Type:       domainid.CredentialType(m.Type),
		Name:       m.Name,
		Prefix:     m.Prefix,
		SecretHash: m.SecretHash,
		ScopeID:    m.ScopeID,
		ExpiresAt:  m.ExpiresAt,
		RevokedAt:  m.RevokedAt,
		LastUsedAt: m.LastUsedAt,
		CreatedAt:  m.CreatedAt,
	}
	if err := unmarshalJSONStrict("credentials.permissions_json", m.PermissionsJSON, &c.Permissions); err != nil {
		return domainid.Credential{}, err
	}
	return c, nil
}

func toSession(m sessionModel) domainid.Session {
	return domainid.Session{
		ID:         m.ID,
		RealmID:    m.RealmID,
		AccountID:  m.AccountID,
		ClientID:   m.ClientID,
		BindingKey: m.BindingKey,
		TokenHash:  m.TokenHash,
		IP:         m.IP,
		UserAgent:  m.UserAgent,
		LastSeenAt: m.LastSeenAt,
		ExpiresAt:  m.ExpiresAt,
		RevokedAt:  m.RevokedAt,
		CreatedAt:  m.CreatedAt,
	}
}

func toScopeNode(m scopeNodeModel) (authz.ScopeNode, error) {
	n := authz.ScopeNode{
		ID:        m.ID,
		ParentID:  m.ParentID,
		Path:      m.Path,
		Depth:     m.Depth,
		Kind:      authz.ScopeKind(m.Kind),
		Slug:      m.Slug,
		Name:      m.Name,
		OwnerID:   m.OwnerID,
		CreatedAt: m.CreatedAt,
		UpdatedAt: m.UpdatedAt,
		DeletedAt: m.DeletedAt,
	}
	if err := unmarshalJSONStrict("scope_nodes.boundary_json", m.BoundaryJSON, &n.Boundary); err != nil {
		return authz.ScopeNode{}, err
	}
	if err := unmarshalJSONStrict("scope_nodes.attributes_json", m.AttributesJSON, &n.Attributes); err != nil {
		return authz.ScopeNode{}, err
	}
	return n, nil
}

func toPolicyRole(m policyRoleModel) (authz.PolicyRole, error) {
	r := authz.PolicyRole{
		ID:              m.ID,
		RealmID:         m.RealmID,
		ScopeID:         m.ScopeID,
		SystemRealmOnly: m.SystemRealmOnly,
		Name:            m.Name,
		Description:     m.Description,
		BuiltIn:         m.BuiltIn,
		InheritsFrom:    m.InheritsFrom,
		Rules:           map[string]authz.Effect{},
		ConditionJSON:   m.ConditionJSON,
		CreatedAt:       m.CreatedAt,
		UpdatedAt:       m.UpdatedAt,
	}
	if err := unmarshalJSONStrict("policy_roles.allowed_scope_kinds_json", m.AllowedScopeKindsJSON, &r.AllowedScopeKinds); err != nil {
		return authz.PolicyRole{}, err
	}
	if err := unmarshalJSONStrict("policy_roles.rules_json", m.RulesJSON, &r.Rules); err != nil {
		return authz.PolicyRole{}, err
	}
	return r, nil
}

func toPolicyBinding(m policyBindingModel) authz.PolicyBinding {
	return authz.PolicyBinding{
		ID:          m.ID,
		ScopeID:     m.ScopeID,
		RealmID:     m.RealmID,
		SubjectType: authz.SubjectType(m.SubjectType),
		SubjectID:   m.SubjectID,
		RoleID:      m.RoleID,
		Inheritable: m.Inheritable,
		StartsAt:    m.StartsAt,
		ExpiresAt:   m.ExpiresAt,
		Reason:      m.Reason,
		CreatedAt:   m.CreatedAt,
	}
}

func toResourceGrant(m resourceGrantModel) (authz.ResourceGrant, error) {
	g := authz.ResourceGrant{
		ID:           m.ID,
		ScopeID:      m.ScopeID,
		RealmID:      m.RealmID,
		ResourceType: m.ResourceType,
		ResourceID:   m.ResourceID,
		SubjectType:  authz.SubjectType(m.SubjectType),
		SubjectID:    m.SubjectID,
		Action:       m.Action,
		Effect:       authz.Effect(m.Effect),
		StartsAt:     m.StartsAt,
		ExpiresAt:    m.ExpiresAt,
		Reason:       m.Reason,
		CreatedAt:    m.CreatedAt,
	}
	if m.ConstraintJSON != nil && *m.ConstraintJSON != "" {
		raw := []byte(*m.ConstraintJSON)
		if !json.Valid(raw) {
			return authz.ResourceGrant{}, fmt.Errorf("gormstore: corrupt resource_grants.constraint_json JSON")
		}
		g.ConstraintJSON = json.RawMessage(raw)
	}
	return g, nil
}
