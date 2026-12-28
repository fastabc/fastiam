// Package fastiam provides top-level single-realm and multi-realm facades
// and host extension SPIs for IAM, RBAC+ABAC policy evaluation, auditing, and PDP.
package fastiam

import (
	"context"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/scope"
	"github.com/fastabc/fastkit/cryptox"
)

// Host extension SPIs re-exported at the root package for ergonomic wiring.
type (
	SessionBindingResolver = iam.SessionBindingResolver
	RealmPriorityResolver  = iam.RealmPriorityResolver
	ClientGrantResolver    = iam.ClientGrantResolver
	RealmUpdateGuard       = iam.RealmUpdateGuard
	ScopeAnchorGuard       = scope.AnchorGuard
	SpanStarter            = policy.SpanStarter
	ResourceConstraint     = policy.ResourceConstraint
	ResourceGrantRule      = policy.ResourceGrantRule
)

// MultiRealmConfig configures a full multi-realm fastiam Runtime.
type MultiRealmConfig struct {
	SigningKeyID        string
	SigningSecret       []byte
	SecretBox           *cryptox.SecretBox
	TokenPolicy         iam.TokenPolicy
	Hasher              password.Hasher
	TOTPIssuer          string
	BasePath            string
	ScopeSchema         authz.ScopeSchema
	AnchorGuard         ScopeAnchorGuard
	RealmGuard          RealmUpdateGuard
	SessionBinding      SessionBindingResolver
	RealmPriority       RealmPriorityResolver
	ClientGrants        ClientGrantResolver
	ScopeFromContext    func(context.Context) string
	Tracer              SpanStarter
	Ephemeral           coord.EphemeralStore
	Limiter             coord.Limiter
	RevisionBroadcaster coord.RevisionBroadcaster
	RevisionChannel     coord.RevisionChannel
	Constraints         []ResourceConstraint
	Permissions         *policy.Registry
	Now                 func() time.Time
}

// SingleRealmConfig configures a streamlined single-realm fastiam Runtime.
type SingleRealmConfig struct {
	RealmID             string // defaults to "system"
	Boundary            []string
	SessionCookieName   string
	SigningKeyID        string
	SigningSecret       []byte
	SecretBox           *cryptox.SecretBox
	TokenPolicy         iam.TokenPolicy
	Hasher              password.Hasher
	TOTPIssuer          string
	ScopeKinds          []string // optional flat child kinds allowed under root
	ScopeFromContext    func(context.Context) string
	Tracer              SpanStarter
	Constraints         []ResourceConstraint
	Permissions         *policy.Registry
	Ephemeral           coord.EphemeralStore
	Limiter             coord.Limiter
	RevisionBroadcaster coord.RevisionBroadcaster
	RevisionChannel     coord.RevisionChannel
	Now                 func() time.Time
}
