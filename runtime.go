package fastiam

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/fastabc/fastiam/audit"
	"github.com/fastabc/fastiam/coord"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/pdp"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/scope"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/lifecycle"
)

// Runtime bundles Store, Scope, Policy, Audit, Realms, Identity, Invitations, OIDC, and PDP services under one facade.
type Runtime struct {
	Store       store.Store
	Scopes      *scope.Service
	Policy      *policy.Engine
	Audit       *audit.Recorder
	Realms      *iam.RealmRegistry
	Identity    *iam.AuthService
	Invitations *iam.InvitationService
	OIDC        *iam.OIDCServer
	PDP         *pdp.DecisionService
	realmID     string
	scopeFn     func(context.Context) string
	stopSync    context.CancelFunc
	syncDone    <-chan struct{}
	shutdown    lifecycle.Shutdown
}

// NewMultiRealm constructs a full multi-realm Runtime with optional host SPIs.
func NewMultiRealm(st store.Store, cfg MultiRealmConfig) (*Runtime, error) {
	if st == nil {
		return nil, errors.New("fastiam: store is required")
	}
	if len(cfg.SigningSecret) < cryptox.MinSigningKeyBytes && cfg.TokenPolicy.Ring == nil {
		return nil, errors.New("fastiam: SigningSecret (>= 32 bytes) or TokenPolicy.Ring is required")
	}
	schema := cfg.ScopeSchema
	if schema.Name == "" && len(schema.AllowedChildren) == 0 {
		// An unnamed schema still uses the enterprise kind hierarchy. Preserve
		// a host-supplied depth bound instead of silently replacing it.
		maxDepth := schema.MaxDepth
		schema = authz.EnterpriseScopeSchema()
		if maxDepth > 0 {
			schema.MaxDepth = maxDepth
		}
	}
	scopes := scope.NewService(st, schema)
	if cfg.AnchorGuard != nil {
		scopes.AddAnchorGuard(cfg.AnchorGuard)
	}

	eng := policy.NewEngine(st, cfg.Permissions,
		policy.WithClock(cfg.Now),
		policy.WithTracer(cfg.Tracer),
	)
	for _, c := range cfg.Constraints {
		eng.RegisterConstraint(c)
	}

	aud := audit.NewRecorder(st, audit.Config{ScopeFromContext: cfg.ScopeFromContext})
	if cfg.Now != nil {
		aud = aud.WithNow(cfg.Now)
	}

	realms := iam.NewRealmRegistry(st)
	realms.SetBoundaryValidator(eng.ValidateBusinessBoundary)
	realms.SetClock(cfg.Now)
	realms.SetAudit(aud)
	if cfg.RealmGuard != nil {
		realms.AddUpdateGuard(cfg.RealmGuard)
	}

	authCfg := iam.AuthConfig{
		ClientGrants:   cfg.ClientGrants,
		SessionBinding: cfg.SessionBinding,
		RealmPriority:  cfg.RealmPriority,
		TokenPolicy:    cfg.TokenPolicy,
		SecretBox:      cfg.SecretBox,
		SigningKeyID:   cfg.SigningKeyID,
		SigningSecret:  cfg.SigningSecret,
		TOTPIssuer:     cfg.TOTPIssuer,
		Audit:          aud,
		Ephemeral:      cfg.Ephemeral,
		Limiter:        cfg.Limiter,
		Hasher:         cfg.Hasher,
		Now:            cfg.Now,
	}
	// Validate all local service configuration before writing realm state or
	// starting background subscriptions. A bad hasher or key must not seed the store.
	authSvc, err := iam.NewAuthService(st, realms, authCfg)
	if err != nil {
		return nil, err
	}
	pdpSvc, err := pdp.NewStoreService(st, eng, authSvc)
	if err != nil {
		return nil, err
	}
	if _, err := scopes.EnsureRoot(context.Background(), "Root"); err != nil {
		return nil, err
	}
	if _, err := realms.EnsureSystemRealm(context.Background(), cfg.BasePath); err != nil {
		return nil, err
	}

	var (
		stopSync context.CancelFunc
		syncDone <-chan struct{}
	)
	if cfg.RevisionBroadcaster != nil {
		ch := cfg.RevisionChannel
		if ch == "" {
			ch = coord.PolicyRevision
		}
		syncCtx, cancel := context.WithCancel(context.Background())
		done, err := eng.StartRevisionSync(syncCtx, cfg.RevisionBroadcaster, ch, realms.NotifyPolicyVersion)
		if err != nil {
			cancel()
			return nil, err
		}
		stopSync = cancel
		syncDone = done
	}

	return &Runtime{
		Store:       st,
		Scopes:      scopes,
		Policy:      eng,
		Audit:       aud,
		Realms:      realms,
		Identity:    authSvc,
		Invitations: iam.NewInvitationService(authSvc),
		OIDC:        iam.NewOIDCServer(authSvc),
		PDP:         pdpSvc,
		realmID:     domainid.SystemRealmID,
		scopeFn:     cfg.ScopeFromContext,
		stopSync:    stopSync,
		syncDone:    syncDone,
	}, nil
}

// NewSingleRealm constructs a streamlined single-realm Runtime with optional flat ScopeKinds.
func NewSingleRealm(st store.Store, cfg SingleRealmConfig) (*Runtime, error) {
	realmID := strings.ToLower(strings.TrimSpace(cfg.RealmID))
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
				string(authz.ScopeKindPlatform): allowed,
			},
		}
	}
	var binding SessionBindingResolver
	if cn := strings.TrimSpace(cfg.SessionCookieName); cn != "" {
		binding = fixedCookieBinding{name: cn}
	}
	rt, err := NewMultiRealm(st, MultiRealmConfig{
		SigningKeyID:        cfg.SigningKeyID,
		SigningSecret:       cfg.SigningSecret,
		SecretBox:           cfg.SecretBox,
		TokenPolicy:         cfg.TokenPolicy,
		Hasher:              cfg.Hasher,
		TOTPIssuer:          cfg.TOTPIssuer,
		ScopeSchema:         schema,
		SessionBinding:      binding,
		ScopeFromContext:    cfg.ScopeFromContext,
		Tracer:              cfg.Tracer,
		Constraints:         cfg.Constraints,
		Permissions:         cfg.Permissions,
		Ephemeral:           cfg.Ephemeral,
		Limiter:             cfg.Limiter,
		RevisionBroadcaster: cfg.RevisionBroadcaster,
		RevisionChannel:     cfg.RevisionChannel,
		Now:                 cfg.Now,
	})
	if err != nil {
		return nil, err
	}
	if realmID != domainid.SystemRealmID {
		seeded, _, err := rt.Realms.SeedRealmIfAbsent(context.Background(), domainid.RealmSpec{
			ID:          realmID,
			Name:        realmID,
			RootScopeID: authz.RootScopeID,
			Boundary:    cfg.Boundary,
		})
		// Seeding intentionally skips retired realms. A runtime bound to one
		// cannot serve requests and must not report successful startup.
		if err == nil && seeded.ID == "" {
			err = store.ErrRealmRetired
		}
		if err != nil {
			rt.stopRevisionSync()
			return nil, err
		}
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
	return r.Identity.ConsumeStepUpToken(ctx, p.SessionID, p.RealmID, p.AccountID, action, targetID, proof)
}

// RecordAudit persists an operational audit event for principal.
func (r *Runtime) RecordAudit(ctx context.Context, action, target string, p domainid.Principal) error {
	realmID := strings.TrimSpace(p.RealmID)
	if realmID == "" {
		realmID = r.realmID
	}
	scopeID := ""
	if r.scopeFn != nil {
		scopeID = strings.TrimSpace(r.scopeFn(ctx))
	}
	if scopeID == "" {
		scopeID = authz.RootScopeID
	}
	return r.Audit.Record(ctx, domainaudit.Input{
		RealmID:   realmID,
		ActorID:   p.AccountID,
		ActorName: p.DisplayName,
		Action:    action,
		Target:    target,
		ScopeID:   scopeID,
		Result:    domainaudit.OutcomeSuccess,
	})
}

func (r *Runtime) stopRevisionSync() {
	if r != nil && r.stopSync != nil {
		r.stopSync()
		if r.syncDone != nil {
			<-r.syncDone
		}
	}
}

// Close stops background revision synchronization before closing the underlying
// store. Concurrent and repeated callers share the same cleanup and its result.
func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}
	return r.shutdown.Wait(context.Background(), func(progress func(string)) error {
		if r.stopSync != nil {
			progress("revision sync")
			r.stopRevisionSync()
		}
		if r.Store == nil {
			return nil
		}
		progress("store")
		return r.Store.Close()
	})
}
