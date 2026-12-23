package fastiam

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/fastabc/fastiam/audit"
	"github.com/fastabc/fastiam/authkit/password"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/pdp"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/scope"
	"github.com/fastabc/fastiam/store"
)

// Runtime bundles Store, Scope, Policy, Audit, IAM, and PDP services under one facade.
type Runtime struct {
	Store   store.Store
	Scopes  *scope.Service
	Policy  *policy.Engine
	Audit   *audit.Recorder
	IAM     *iam.AuthService
	PDP     *pdp.DecisionService
	realmID string
}

// NewMultiRealm constructs a full multi-realm Runtime with optional host SPIs.
func NewMultiRealm(st store.Store, cfg MultiRealmConfig) (*Runtime, error) {
	if st == nil {
		return nil, errors.New("fastiam: store is required")
	}
	if len(cfg.SigningSecret) < password.MinSigningKeyBytes && cfg.TokenPolicy.Ring == nil {
		return nil, errors.New("fastiam: SigningSecret (>= 32 bytes) or TokenPolicy.Ring is required")
	}
	schema := cfg.ScopeSchema
	if schema.Name == "" && len(schema.AllowedChildren) == 0 {
		schema = authz.EnterpriseScopeSchema()
	}
	scopes := scope.NewService(st, schema)
	if cfg.AnchorGuard != nil {
		scopes.AddAnchorGuard(cfg.AnchorGuard)
	}
	if _, err := scopes.EnsureRoot(context.Background(), "Root"); err != nil {
		return nil, err
	}

	eng := policy.NewEngine(st, cfg.Permissions)
	if cfg.Tracer != nil {
		eng.SetTracer(cfg.Tracer)
	}
	for _, c := range cfg.Constraints {
		eng.RegisterConstraint(c)
	}

	aud := audit.NewRecorder(st, audit.Config{ScopeFromContext: cfg.ScopeFromContext})
	if cfg.Now != nil {
		aud = aud.WithNow(cfg.Now)
	}

	realms := iam.NewRealmRegistry(st)
	if cfg.RealmGuard != nil {
		realms.AddUpdateGuard(cfg.RealmGuard)
	}
	if _, err := realms.EnsureSystemRealm(context.Background(), cfg.BasePath); err != nil {
		return nil, err
	}

	authCfg := iam.AuthConfig{
		ClientGrants:   cfg.ClientGrants,
		SessionBinding: cfg.SessionBinding,
		RealmPriority:  cfg.RealmPriority,
		TokenPolicy:    cfg.TokenPolicy,
		SecretBox:      cfg.SecretBox,
		SigningKeyID:   cfg.SigningKeyID,
		SigningSecret:  string(cfg.SigningSecret),
		TOTPIssuer:     cfg.TOTPIssuer,
		Audit:          aud,
		Ephemeral:      cfg.Ephemeral,
		Limiter:        cfg.Limiter,
		Hasher:         cfg.Hasher,
		Now:            cfg.Now,
	}
	authSvc, err := iam.NewAuthService(st, realms, authCfg)
	if err != nil {
		return nil, err
	}
	pdpSvc, err := pdp.NewStoreService(st, eng, authSvc)
	if err != nil {
		return nil, err
	}

	return &Runtime{
		Store:   st,
		Scopes:  scopes,
		Policy:  eng,
		Audit:   aud,
		IAM:     authSvc,
		PDP:     pdpSvc,
		realmID: domainid.SystemRealmID,
	}, nil
}

// NewSingleRealm constructs a streamlined single-realm Runtime with optional flat ScopeKinds.
func NewSingleRealm(st store.Store, cfg SingleRealmConfig) (*Runtime, error) {
	realmID := strings.TrimSpace(cfg.RealmID)
	if realmID == "" {
		realmID = domainid.SystemRealmID
	}
	schema := authz.UnrestrictedScopeSchema()
	if len(cfg.ScopeKinds) > 0 {
		allowed := append([]string(nil), cfg.ScopeKinds...)
		schema = authz.ScopeSchema{
			Name:     "single_realm",
			MaxDepth: 1,
			AllowedChildren: map[string][]string{
				"platform": allowed,
			},
		}
	}
	var binding SessionBindingResolver
	if cn := strings.TrimSpace(cfg.SessionCookieName); cn != "" {
		binding = fixedCookieBinding{name: cn}
	}
	rt, err := NewMultiRealm(st, MultiRealmConfig{
		SigningKeyID:   cfg.SigningKeyID,
		SigningSecret:  cfg.SigningSecret,
		SecretBox:      cfg.SecretBox,
		TokenPolicy:    cfg.TokenPolicy,
		Hasher:         cfg.Hasher,
		TOTPIssuer:     cfg.TOTPIssuer,
		ScopeSchema:    schema,
		SessionBinding: binding,
		Constraints:    cfg.Constraints,
		Permissions:    cfg.Permissions,
		Ephemeral:      cfg.Ephemeral,
		Limiter:        cfg.Limiter,
		Now:            cfg.Now,
	})
	if err != nil {
		return nil, err
	}
	rt.realmID = realmID
	return rt, nil
}

type fixedCookieBinding struct{ name string }

func (fixedCookieBinding) BindingKey(context.Context) string { return "default" }
func (f fixedCookieBinding) CookieName(_ context.Context, _ domainid.Realm, https bool) string {
	base := strings.TrimPrefix(strings.TrimPrefix(f.name, "__Host-"), "_")
	if https {
		return "__Host-" + base
	}
	return "_" + base
}

// Check evaluates permission at scopeID for principal.
func (r *Runtime) Check(ctx context.Context, p domainid.Principal, permission, scopeID string) (authz.PolicyDecision, error) {
	if p.RealmID == "" {
		p.RealmID = r.realmID
	}
	return r.Policy.CheckDecision(ctx, authz.PolicyRequest{
		Principal:  p,
		Target:     authz.EvalTarget{ScopeID: scopeID},
		Permission: permission,
	})
}

// Evaluate runs the full 6-step policy evaluation pipeline with trace details.
func (r *Runtime) Evaluate(ctx context.Context, req authz.PolicyRequest) (authz.PolicyDecision, error) {
	if req.Principal.RealmID == "" {
		req.Principal.RealmID = r.realmID
	}
	return r.Policy.Evaluate(ctx, req)
}

// ConsumeStepUp atomically consumes a single-use step-up proof from r.
func (r *Runtime) ConsumeStepUp(ctx context.Context, req *http.Request, action, targetID string) error {
	p, ok := domainid.PrincipalFrom(ctx)
	if !ok {
		return iam.ErrUnauthorized
	}
	proof := ""
	if req != nil {
		proof = strings.TrimSpace(req.Header.Get(iam.StepUpHeader))
	}
	return r.IAM.ConsumeStepUpToken(ctx, p.SessionID, p.RealmID, p.AccountID, action, targetID, proof)
}

// RecordAudit persists an operational audit event for principal.
func (r *Runtime) RecordAudit(ctx context.Context, action, target string, p domainid.Principal) error {
	return r.Audit.Record(ctx, domainaudit.Input{
		RealmID:   p.RealmID,
		ActorID:   p.AccountID,
		ActorName: p.DisplayName,
		Action:    action,
		Target:    target,
		ScopeID:   authz.RootScopeID,
		Result:    domainaudit.OutcomeSuccess,
	})
}

// Close releases underlying store resources.
func (r *Runtime) Close() error {
	if r == nil || r.Store == nil {
		return nil
	}
	return r.Store.Close()
}
