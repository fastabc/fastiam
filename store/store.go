package store

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

// DefaultTablePrefix is the default SQL/KV namespace prefix for IAM tables.
const DefaultTablePrefix = "iam_"

var (
	tablePrefixPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}_$`)
	sqlSchemaPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// TableOptions configures SQL schema and table name prefixing for multi-service data classification.
type TableOptions struct {
	// Schema is an optional SQL schema name (for example "iam" on PostgreSQL).
	// When empty, the connection default schema is used.
	Schema string
	// Prefix is the table name prefix (defaults to "iam_"). Any non-empty prefix
	// without a trailing "_" is automatically normalized with a trailing "_"
	// (for example "app_auth" -> "app_auth_"), capped at 32 lowercase ASCII bytes.
	Prefix string
	// NoPrefix disables table name prefixing when Prefix is empty (useful together
	// with Schema to produce tables such as "iam"."realms").
	NoPrefix bool
}

// NormalizedTableOptions holds validated SQL schema and table prefix values.
type NormalizedTableOptions struct {
	Schema string
	Prefix string
}

// Resolve validates and normalizes o into a NormalizedTableOptions.
func (o TableOptions) Resolve() (NormalizedTableOptions, error) {
	schema := strings.TrimSpace(o.Schema)
	if schema != "" && !sqlSchemaPattern.MatchString(schema) {
		return NormalizedTableOptions{}, fmt.Errorf("%w: invalid sql schema %q", domain.ErrInvalid, o.Schema)
	}
	rawPrefix := strings.TrimSpace(o.Prefix)
	if rawPrefix == "" {
		if o.NoPrefix {
			return NormalizedTableOptions{Schema: schema, Prefix: ""}, nil
		}
		return NormalizedTableOptions{Schema: schema, Prefix: DefaultTablePrefix}, nil
	}
	if o.NoPrefix {
		return NormalizedTableOptions{}, fmt.Errorf("%w: cannot set both Prefix and NoPrefix", domain.ErrInvalid)
	}
	if !strings.HasSuffix(rawPrefix, "_") {
		rawPrefix += "_"
	}
	if !tablePrefixPattern.MatchString(rawPrefix) {
		return NormalizedTableOptions{}, fmt.Errorf("%w: invalid table prefix %q (max 32 lowercase ASCII bytes)", domain.ErrInvalid, o.Prefix)
	}
	return NormalizedTableOptions{Schema: schema, Prefix: rawPrefix}, nil
}

// Normalize validates and returns the effective table prefix, defaulting empty strings to DefaultTablePrefix.
func (o TableOptions) Normalize() (string, error) {
	resolved, err := o.Resolve()
	if err != nil {
		return "", err
	}
	return resolved.Prefix, nil
}

// Store composes the 12 pure IAM persistence ports.
type Store interface {
	TxManager
	RealmStore
	ClientStore
	IdPStore
	DirectoryStore
	CredentialStore
	SessionStore
	AuthTokenStore
	InvitationStore
	ScopeStore
	PolicyStore
	AuditStore
	Close() error
}

// TxManager coordinates atomic transactions, repeatable-read snapshots,
// and monotonic policy revision bumps.
type TxManager interface {
	WithTx(ctx context.Context, fn func(tx Store) error) error
	WithSnapshot(ctx context.Context, fn func(tx Store) error) error
	WithPolicyTx(ctx context.Context, fn func(tx Store) error) (int64, error)
	WithPolicyFence(ctx context.Context, fn func(tx Store) error) (int64, error)
	PolicyVersion(ctx context.Context) (int64, error)
	BumpPolicyVersion(ctx context.Context) (int64, error)
}

// RealmStore persists top-level isolated Realms with permanent retirement IDs.
type RealmStore interface {
	CreateRealm(ctx context.Context, r domainid.Realm) error
	GetRealm(ctx context.Context, id string) (domainid.Realm, error)
	ListRealms(ctx context.Context) ([]domainid.Realm, error)
	UpdateRealm(ctx context.Context, r domainid.Realm) error
	DeleteRealm(ctx context.Context, id string) error
}

// ClientStore persists Realm-scoped OAuth2/OIDC clients and SPIFFE workloads.
type ClientStore interface {
	CreateClient(ctx context.Context, c domainid.Client) error
	GetClient(ctx context.Context, realmID, id string) (domainid.Client, error)
	GetClientBySPIFFEURI(ctx context.Context, spiffeURI string) (domainid.Client, error)
	ListClients(ctx context.Context, realmID string) ([]domainid.Client, error)
	UpdateClient(ctx context.Context, c domainid.Client) error
	DeleteClient(ctx context.Context, realmID, id string) error
}

// IdPStore persists Realm-scoped upstream Identity Providers and ExternalIdentity mappings.
type IdPStore interface {
	UpsertIdentityProvider(ctx context.Context, p domainid.IdentityProvider) error
	GetIdentityProvider(ctx context.Context, realmID, id string) (domainid.IdentityProvider, error)
	ListIdentityProviders(ctx context.Context, realmID string) ([]domainid.IdentityProvider, error)
	DeleteIdentityProvider(ctx context.Context, realmID, id string) error

	UpsertExternalIdentity(ctx context.Context, ext domainid.ExternalIdentity) error
	GetExternalIdentity(ctx context.Context, realmID, providerID, issuer, subject string) (domainid.ExternalIdentity, error)
	ListExternalIdentitiesByAccount(ctx context.Context, realmID, accountID string) ([]domainid.ExternalIdentity, error)
	DeleteExternalIdentity(ctx context.Context, realmID, accountID, providerID, issuer, subject string) error
}

// DirectoryStore persists Realm-partitioned Accounts and nested Groups.
type DirectoryStore interface {
	CreateAccount(ctx context.Context, a domainid.Account) error
	GetAccount(ctx context.Context, realmID, accountID string) (domainid.Account, error)
	GetAccountByID(ctx context.Context, accountID string) (domainid.Account, error)
	GetAccountByEmail(ctx context.Context, realmID, email string) (domainid.Account, error)
	GetAccountByUsername(ctx context.Context, realmID, username string) (domainid.Account, error)
	LockAccountForLogin(ctx context.Context, realmID, identifier string) (domainid.Account, error)
	PageAccounts(ctx context.Context, filter AccountFilter) (domain.Page[domainid.Account], error)
	UpdateAccount(ctx context.Context, a domainid.Account) error
	SetAccountLastLogin(ctx context.Context, realmID, accountID string, at time.Time, ip, method string) error
	SetAccountLoginAttempts(ctx context.Context, realmID, accountID string, failures int, failedAt, lockUntil *time.Time) error
	DeleteAccount(ctx context.Context, realmID, accountID string) error

	CreateGroup(ctx context.Context, g domainid.Group) error
	GetGroup(ctx context.Context, realmID, groupID string) (domainid.Group, error)
	ListGroups(ctx context.Context, filter GroupFilter) ([]domainid.Group, error)
	UpdateGroup(ctx context.Context, g domainid.Group) error
	DeleteGroup(ctx context.Context, realmID, groupID string) error
	AddGroupMember(ctx context.Context, realmID, groupID, accountID string) error
	RemoveGroupMember(ctx context.Context, realmID, groupID, accountID string) error
	ListGroupMemberIDs(ctx context.Context, realmID, groupID string) ([]string, error)
}

// CredentialStore persists polymorphic authentication secrets.
type CredentialStore interface {
	CreateCredential(ctx context.Context, c domainid.Credential) error
	UpsertCredential(ctx context.Context, c domainid.Credential) error
	GetCredential(ctx context.Context, realmID, id string) (domainid.Credential, error)
	GetCredentialBySecretHash(ctx context.Context, credType domainid.CredentialType, secretHash string) (domainid.Credential, error)
	ListCredentials(ctx context.Context, realmID, accountID string, credType domainid.CredentialType) ([]domainid.Credential, error)
	UpdateCredential(ctx context.Context, c domainid.Credential) error
	TouchCredentialUsage(ctx context.Context, id string, at, cutoff time.Time) error
	RevokeCredential(ctx context.Context, realmID, id string) error
	DeleteCredential(ctx context.Context, realmID, id string) error
}

// SessionStore persists Realm-isolated authenticated sessions.
type SessionStore interface {
	CreateSession(ctx context.Context, s domainid.Session) error
	GetSession(ctx context.Context, realmID, id string) (domainid.Session, error)
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (domainid.Session, error)
	ListAccountSessions(ctx context.Context, realmID, accountID string) ([]domainid.Session, error)
	TouchSession(ctx context.Context, id string, at, cutoff time.Time) error
	RevokeSession(ctx context.Context, realmID, id string) error
	RevokeAllAccountSessions(ctx context.Context, realmID, accountID string) error
	PruneExpiredSessions(ctx context.Context, before time.Time) error
}

// AuthTokenStore persists short-lived authentication tokens (password resets, OAuth auth codes, and OAuth access tokens).
type AuthTokenStore interface {
	PutPasswordReset(ctx context.Context, reset domainid.PasswordReset) error
	ConsumePasswordReset(ctx context.Context, realmID, tokenHash string, now time.Time) (string, error)
	DeletePasswordResets(ctx context.Context, realmID, accountID string) error

	CreateOAuthAuthCode(ctx context.Context, code domainid.OAuthAuthCode) error
	ConsumeOAuthAuthCode(ctx context.Context, codeHash string, now time.Time) (domainid.OAuthAuthCode, error)
	CreateOAuthAccessToken(ctx context.Context, tok domainid.OAuthAccessToken) error
	GetOAuthAccessToken(ctx context.Context, tokenHash string) (domainid.OAuthAccessToken, error)
	RevokeOAuthAccessToken(ctx context.Context, tokenHash string) error

	RevokeAccountAuthTokens(ctx context.Context, realmID, accountID string) (int64, error)
	PruneExpiredAuthTokens(ctx context.Context, before time.Time) (int64, error)
}

// InvitationStore persists Realm- and Scope-bound onboarding invitations with optimistic CAS transitions.
type InvitationStore interface {
	CreateInvitation(ctx context.Context, inv domainid.Invitation) error
	GetInvitation(ctx context.Context, realmID, id string) (domainid.Invitation, error)
	GetInvitationByTokenHash(ctx context.Context, tokenHash string) (domainid.Invitation, error)
	PageInvitations(ctx context.Context, filter InvitationFilter, now time.Time) (domain.Page[domainid.Invitation], error)
	ConsumeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error
	RevokeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error
	RevokePendingAccountInvitations(ctx context.Context, realmID, accountID, email string, now time.Time) (int64, error)
	PruneExpiredInvitations(ctx context.Context, before time.Time) (int64, error)
}

// ScopeStore persists the arbitrary-depth Typed Scope Tree with soft-delete recycle bin and purge.
type ScopeStore interface {
	CreateScopeNode(ctx context.Context, n authz.ScopeNode) error
	GetScopeNode(ctx context.Context, id string) (authz.ScopeNode, error)
	GetScopeNodesByIDs(ctx context.Context, ids []string) ([]authz.ScopeNode, error)
	ListScopeNodes(ctx context.Context, filter ScopeFilter) ([]authz.ScopeNode, error)
	UpdateScopeNode(ctx context.Context, n authz.ScopeNode) error
	MoveScopeSubtree(ctx context.Context, nodeID, newParentID string) error
	SoftDeleteScopeNode(ctx context.Context, id string) error
	RestoreScopeNode(ctx context.Context, id string) error
	PurgeScopeNode(ctx context.Context, id string) error
}

// PolicyStore persists PolicyRoles, PolicyBindings, and virtual-leaf ResourceGrants.
type PolicyStore interface {
	UpsertRole(ctx context.Context, r authz.PolicyRole) error
	GetRole(ctx context.Context, id string) (authz.PolicyRole, error)
	ListRoles(ctx context.Context, filter RoleFilter) ([]authz.PolicyRole, error)
	DeleteRole(ctx context.Context, id string) error

	CreateBinding(ctx context.Context, b authz.PolicyBinding) error
	GetBinding(ctx context.Context, id string) (authz.PolicyBinding, error)
	ListBindingsByScopes(ctx context.Context, realmID string, scopeIDs []string) ([]authz.PolicyBinding, error)
	ListAllBindings(ctx context.Context) ([]authz.PolicyBinding, error)
	PageBindings(ctx context.Context, filter BindingFilter) (domain.Page[authz.PolicyBinding], error)
	DeleteBinding(ctx context.Context, id string) error

	CreateGrant(ctx context.Context, g authz.ResourceGrant) error
	GetGrant(ctx context.Context, id string) (authz.ResourceGrant, error)
	ListGrantsForResource(ctx context.Context, realmID, scopeID, resourceType, resourceID string) ([]authz.ResourceGrant, error)
	PageGrants(ctx context.Context, filter GrantFilter) (domain.Page[authz.ResourceGrant], error)
	DeleteGrant(ctx context.Context, id string) error
}

// AuditStore persists immutable operational audit and authentication login events.
type AuditStore interface {
	AppendAudit(ctx context.Context, ev domainaudit.Event) error
	PageAudits(ctx context.Context, filter AuditEventFilter) (domain.Page[domainaudit.Event], error)
	PruneAudits(ctx context.Context, before time.Time) (int64, error)

	AppendLoginEvent(ctx context.Context, ev domainaudit.LoginEvent) error
	PageLoginEvents(ctx context.Context, filter LoginEventFilter) (domain.Page[domainaudit.LoginEvent], error)
	PruneLoginEvents(ctx context.Context, before time.Time) (int64, error)
}
