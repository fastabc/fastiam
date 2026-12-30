// Package admin exposes FastIAM administration on a host-mounted HTTP handler.
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/domain"
	da "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/httpx"
	"github.com/fastabc/fastkit/jsonx"
	"github.com/fastabc/fastkit/pagex"
)

type Mode string
type RealmRouting string

const (
	ModeSingleRealm    Mode         = "single_realm"
	ModeMultiRealm     Mode         = "multi_realm"
	RealmRoutingHeader RealmRouting = "header"
	RealmRoutingPath   RealmRouting = "path"
)

type MutationEvent struct {
	Kind, Action, RealmID, ScopeID, ResourceID, ActorID string
}

// FeatureFlags defaults to all features available in the configured tier/mode.
type FeatureFlags struct {
	AllowGroups          *bool
	AllowRolesWrite      *bool
	AllowGrants          *bool
	AllowConditions      *bool
	AllowScopes          *bool
	AllowScopesWrite     *bool
	AllowClients         *bool
	AllowIdPs            *bool
	AllowInvitations     *bool
	AllowAuthPolicy      *bool
	AllowAuthPolicyWrite *bool
	AllowSimulator       *bool
}

type Config struct {
	Runtime      *fastiam.Runtime
	Tier         Tier
	Mode         Mode
	RealmID      string
	RealmRouting RealmRouting
	// HostSecurity optionally supplies the host's joint authentication and CSRF
	// middleware. It must set a verified FastIAM credential in the request
	// context. A principal or account ID alone is never sufficient.
	// Without it the native system-realm authenticator and CSRF guard are used.
	HostSecurity      func(http.Handler) http.Handler
	CSRF                  middleware.CSRFConfig
	RequireTOTPStepUp     bool
	ExposeSelfPermissions bool // mount GET /self-permissions (single_realm system realm only; excluded from Operations())
	Features              FeatureFlags
	GeoLookup         func(ip string) *id.SessionGeo
	OnMutation        func(context.Context, MutationEvent)
}

type Handler struct {
	cfg         Config
	rt          *fastiam.Runtime
	handler     http.Handler
	operations  []Operation
	invitations *iam.InvitationService
}

// PermissionDescriptors returns the platform permissions used by the handler.
func PermissionDescriptors() []authz.Permission {
	return policy.NewRegistry().List(true)
}

func enabled(v *bool) bool { return v == nil || *v }

// freeze makes the installed routes and the capabilities exposed to the host
// independent of later changes to option variables supplied by the caller.
func (f FeatureFlags) freeze() FeatureFlags {
	freeze := func(p *bool) *bool {
		if p == nil {
			return nil
		}
		v := *p
		return &v
	}
	return FeatureFlags{
		AllowGroups:          freeze(f.AllowGroups),
		AllowRolesWrite:      freeze(f.AllowRolesWrite),
		AllowGrants:          freeze(f.AllowGrants),
		AllowConditions:      freeze(f.AllowConditions),
		AllowScopes:          freeze(f.AllowScopes),
		AllowScopesWrite:     freeze(f.AllowScopesWrite),
		AllowClients:         freeze(f.AllowClients),
		AllowIdPs:            freeze(f.AllowIdPs),
		AllowInvitations:     freeze(f.AllowInvitations),
		AllowAuthPolicy:      freeze(f.AllowAuthPolicy),
		AllowAuthPolicyWrite: freeze(f.AllowAuthPolicyWrite),
		AllowSimulator:       freeze(f.AllowSimulator),
	}
}

func NewHandler(cfg Config) (*Handler, error) {
	rt := cfg.Runtime
	if rt == nil || rt.Identity == nil || rt.Store == nil || rt.Realms == nil || rt.Scopes == nil || rt.Policy == nil || rt.Audit == nil || rt.Invitations == nil {
		return nil, errors.New("httpapi/admin: complete runtime required")
	}
	tier, mode, frozenFeatures, err := resolveFeatures(cfg)
	if err != nil {
		return nil, err
	}
	cfg.Tier = tier
	cfg.Mode = mode
	cfg.Features = frozenFeatures
	if cfg.RealmRouting == "" {
		cfg.RealmRouting = RealmRoutingHeader
	}
	cfg.RealmID = strings.TrimSpace(cfg.RealmID)
	if cfg.RealmID == "" {
		cfg.RealmID = id.SystemRealmID
	}
	if (cfg.Mode != ModeSingleRealm && cfg.Mode != ModeMultiRealm) || (cfg.RealmRouting != RealmRoutingHeader && cfg.RealmRouting != RealmRoutingPath) ||
		(cfg.Mode == ModeSingleRealm && cfg.RealmRouting == RealmRoutingPath) || (cfg.Mode == ModeMultiRealm && cfg.RealmID != id.SystemRealmID) {
		return nil, errors.New("httpapi/admin: invalid realm configuration")
	}
	if cfg.ExposeSelfPermissions && (cfg.Mode != ModeSingleRealm || cfg.RealmID != id.SystemRealmID) {
		return nil, errors.New("httpapi/admin: ExposeSelfPermissions requires single_realm mode on system realm")
	}
	h := &Handler{cfg: cfg, rt: rt}
	h.invitations = rt.Invitations.WithAuthorizer(h.authorizeInvitation)
	mux := http.NewServeMux()
	for _, op := range routes {
		method, path, _ := strings.Cut(op.pattern, " ")
		group, _, _ := strings.Cut(path[1:], "/")
		f := cfg.Features
		if group == "realms" && cfg.Mode == ModeSingleRealm ||
			group == "groups" && !enabled(f.AllowGroups) ||
			group == "roles" && method != "GET" && !enabled(f.AllowRolesWrite) ||
			group == "permissions" && !enabled(f.AllowRolesWrite) ||
			group == "grants" && !enabled(f.AllowGrants) ||
			group == "clients" && !enabled(f.AllowClients) ||
			group == "invitations" && !enabled(f.AllowInvitations) ||
			group == "idps" && !enabled(f.AllowIdPs) ||
			group == "scopes" && !enabled(f.AllowScopes) ||
			group == "scopes" && method != "GET" && !enabled(f.AllowScopesWrite) ||
			group == "auth-policy" && !enabled(f.AllowAuthPolicy) ||
			group == "auth-policy" && method != "GET" && !enabled(f.AllowAuthPolicyWrite) ||
			op.action == "explainPolicyDecision" && !enabled(f.AllowSimulator) {
			continue
		}
		if cfg.RealmRouting == RealmRoutingPath && !slices.Contains([]string{"realms", "scopes", "policy", "permissions"}, group) {
			path = "/realms/{realmId}" + path
		}
		operation := op.describe(method, path)
		mux.HandleFunc(method+" "+path, func(w http.ResponseWriter, r *http.Request) { h.serve(w, r, op, group, operation.Mutating) })
		h.operations = append(h.operations, operation)
	}
	// Mounted outside routes/h.operations so Operations() keeps permission-bearing domain routes only.
	mux.HandleFunc("GET /capabilities", h.serveCapabilities)
	if cfg.ExposeSelfPermissions {
		mux.HandleFunc("GET /self-permissions", h.serveSelfPermissions)
	}
	if cfg.RealmRouting == RealmRoutingPath {
		mux.HandleFunc("GET /realms/{realmId}/capabilities", h.serveCapabilities)
	}
	h.handler = mux
	if cfg.HostSecurity != nil {
		if cfg.CSRF.CookieName != "" || cfg.CSRF.HeaderName != "" || len(cfg.CSRF.AllowedOrigins) != 0 {
			return nil, errors.New("httpapi/admin: choose host security or native CSRF, not both")
		}
		h.handler = cfg.HostSecurity(mux)
		if h.handler == nil {
			return nil, errors.New("httpapi/admin: host security returned nil")
		}
	} else {
		csrf, err := middleware.NewCSRF(cfg.CSRF)
		if err != nil {
			return nil, err
		}
		h.handler = csrf(middleware.Authenticate(rt.Identity, id.NewRealmSet(id.SystemRealmID), true)(mux))
	}
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.handler.ServeHTTP(w, r)
}

type request struct {
	*Handler
	ctx     context.Context
	r       *http.Request
	op      route
	group   string
	tx      store.Store
	actor   id.Principal
	realm   id.Realm
	id      string
	query   url.Values
	page    pagex.Query
	body    json.RawMessage
	decoded bool
	write   bool
	now     time.Time
	event   MutationEvent
	audit   da.Event
	purged  []string
}

var strict = jsonx.Options{RequireObject: true, RejectNull: true, DuplicateKeys: jsonx.StructFold, MaxDepth: 32, DisallowUnknownFields: true}

func (c *request) decode(dst any) error {
	c.decoded = true
	if err := jsonx.DecodeBytes(c.body, 128<<10, dst, strict); err != nil {
		return domain.ErrInvalid
	}
	return nil
}

func systemPrincipal(ctx context.Context) (id.Principal, error) {
	p, ok := id.PrincipalFrom(ctx)
	if !ok || p.AccountID == "" || p.RealmID == "" || p.CredentialID == "" {
		return id.Principal{}, iam.ErrUnauthorized
	}
	// Platform IAM permissions are reserved to system principals even when
	// the target is a single business realm. Never rewrite the actor's realm.
	if p.RealmID != id.SystemRealmID {
		return id.Principal{}, iam.ErrForbidden
	}
	return p, nil
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request, op route, group string, write bool) {
	p, err := systemPrincipal(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	ctx := domain.WithRequestMeta(r.Context(), middleware.RequestMetaForRequest(r))
	c := &request{Handler: h, ctx: ctx, r: r, op: op, group: group, id: r.PathValue("id"), actor: p, query: r.URL.Query(), write: write, now: time.Now().UTC()}
	c.page, err = pagex.ParseQuery(r, pagex.Policy{})
	if err != nil {
		writeError(w, domain.ErrInvalid)
		return
	}
	for _, vs := range c.query {
		if len(vs) != 1 {
			writeError(w, domain.ErrInvalid)
			return
		}
	}
	if err = httpx.DecodeOptionalJSON(w, r, 128<<10, &c.body, httpx.WithJSONOptions(strict)); err != nil {
		writeError(w, err)
		return
	}
	realmID, err := c.targetRealm()
	if err != nil {
		writeError(w, err)
		return
	}
	var result any
	run := func(tx store.Store) error {
		c.tx = tx
		c.realm, err = tx.GetRealm(ctx, realmID)
		if err != nil {
			return err
		}
		if c.write && !c.realm.Enabled {
			return iam.ErrRealmDisabled
		}
		c.actor, err = h.rt.Identity.VerifyDeferredCredentialOnStore(ctx, tx, p, "")
		if err != nil {
			return err
		}
		c.event = MutationEvent{Kind: "iam.updated", RealmID: realmID, ScopeID: c.realm.RootScopeID, ActorID: p.AccountID, ResourceID: c.id, Action: op.action}
		switch group {
		case "roles", "bindings", "grants", "scopes":
			c.event.Kind = "iam.policy.updated"
		case "realms", "auth-policy":
			c.event.Kind = "iam.realm.updated"
		}
		if err := c.require(op.permission, c.realm.RootScopeID); err != nil {
			return err
		}
		// InvitationService owns its transaction and repeats authorization there.
		if c.write && group == "invitations" {
			return nil
		}
		result, err = op.handle(c)
		if err != nil {
			return err
		}
		if len(c.body) > 0 && !c.decoded {
			if err := c.decode(&struct{}{}); err != nil {
				return err
			}
		}
		if !c.write {
			return nil
		}
		e := c.event
		c.audit, err = h.rt.Audit.RecordOnTxEvent(ctx, tx, da.Input{
			RealmID: e.RealmID, ScopeID: e.ScopeID, ActorID: p.AccountID, ActorName: c.actor.DisplayName,
			Action: "iam." + op.action, Target: e.ResourceID, ResourceType: group, ResourceID: e.ResourceID, Result: da.OutcomeSuccess,
		})
		return err
	}
	if c.write && group != "invitations" {
		_, err = h.rt.Store.WithPolicyTx(ctx, run)
	} else {
		err = h.rt.Store.WithSnapshot(ctx, run)
		if err == nil && c.write {
			result, err = c.invitation()
		}
	}
	if err != nil {
		writeError(w, err)
		return
	}
	if c.write {
		if c.event.Kind == "iam.realm.updated" {
			h.rt.Realms.Invalidate()
		}
		if c.audit.ID != "" {
			h.rt.Audit.NotifySinks(ctx, c.audit)
		}
		h.notifyMutation(ctx, c.event)
	}
	if len(c.purged) > 0 {
		if err := h.rt.Scopes.NotifyPurged(ctx, c.purged); err != nil {
			middleware.WriteError(w, 500, "ERR_PURGE_COMMITTED_NOTIFICATION_FAILED", "scope purge committed; host notification failed; reconcile before retrying")
			return
		}
	}
	if op.status == 204 {
		w.WriteHeader(op.status)
		return
	}
	_ = httpx.WriteJSON(w, op.status, result)
}

// Observers run after the durable write. A bad observer must not turn a
// committed operation into a transport failure that encourages a second write.
func (h *Handler) notifyMutation(ctx context.Context, event MutationEvent) {
	if h.cfg.OnMutation == nil {
		return
	}
	defer func() {
		if recover() != nil {
			slog.ErrorContext(ctx, "admin: post-commit mutation observer panicked", "action", event.Action)
		}
	}()
	h.cfg.OnMutation(ctx, event)
}

func (c *request) targetRealm() (string, error) {
	values := c.r.Header.Values("X-FastUI-Realm")
	if len(values) > 1 {
		return "", iam.ErrForbidden
	}
	header := strings.TrimSpace(c.r.Header.Get("X-FastUI-Realm"))
	target := c.cfg.RealmID
	if c.cfg.Mode == ModeMultiRealm {
		if c.group == "realms" {
			return id.SystemRealmID, nil
		}
		if path := c.r.PathValue("realmId"); path != "" {
			target = path
		} else if header != "" {
			target = header
		}
	}
	selector := c.query.Get("realm_id")
	if c.op.action == "explainPolicyDecision" {
		var body struct {
			Realm string `json:"realm_id"`
		}
		if err := json.Unmarshal(c.body, &body); err != nil {
			return "", domain.ErrInvalid
		}
		if selector != "" && selector != body.Realm {
			return "", iam.ErrForbidden
		}
		selector = body.Realm
	}
	if selector != "" && c.group == "policy" && c.cfg.Mode == ModeMultiRealm && header == "" {
		target = selector
	}
	if header != "" && header != target || selector != "" && selector != target {
		return "", iam.ErrForbidden
	}
	return target, nil
}

func (c *request) require(perm, scopeID string) error {
	reqs := []authz.PolicyRequest{{Principal: c.actor, Permission: perm, Target: authz.EvalTarget{ScopeID: scopeID}}}
	allowed, err := c.rt.Policy.CheckManyOnTx(c.ctx, c.tx, reqs)
	if err != nil {
		return err
	}
	if !allowed[0] {
		return iam.ErrForbidden
	}
	return nil
}

func (c *request) scope(scopeID string) (authz.ScopeNode, error) {
	n, err := c.tx.GetScopeNode(c.ctx, scopeID)
	if err != nil {
		return n, err
	}
	if !slices.Contains(n.AncestorIDs(), c.realm.RootScopeID) {
		return n, iam.ErrForbidden
	}
	return n, nil
}

func (c *request) at(scopeID string) error {
	n, err := c.scope(scopeID)
	if err != nil {
		return err
	}
	if n.DeletedAt != nil {
		return iam.ErrForbidden
	}
	c.event.ScopeID = scopeID
	if scopeID == c.realm.RootScopeID {
		return nil
	}
	return c.require(c.op.permission, scopeID)
}

func (c *request) stepUp(action string) error {
	p := c.actor
	if p.Kind != id.AccountKindHuman || p.CredentialKind != id.AuthenticatedSession || p.SessionID == "" || p.Ceiling != nil {
		return iam.ErrForbidden
	}
	if c.cfg.RequireTOTPStepUp {
		return c.rt.Identity.ConsumeStepUpTokenTOTP(c.ctx, p.SessionID, p.RealmID, p.AccountID, action, c.id, c.r.Header.Get(iam.StepUpHeader))
	}
	return c.rt.ConsumeStepUp(c.ctx, c.r, action, c.id)
}

func writeError(w http.ResponseWriter, err error) {
	is := func(es ...error) bool {
		for _, e := range es {
			if errors.Is(err, e) {
				return true
			}
		}
		return false
	}
	switch {
	case is(iam.ErrUnauthorized, iam.ErrSessionExpired):
		middleware.WriteError(w, 401, "ERR_UNAUTHORIZED", "authentication required")
	case is(iam.ErrStepUpTOTPRequired):
		middleware.WriteError(w, 403, "STEP_UP_TOTP_REQUIRED", "totp step-up required")
	case is(iam.ErrStepUpRequired, iam.ErrStepUpInvalid):
		middleware.WriteError(w, 403, "STEP_UP_REQUIRED", "step-up required")
	case is(iam.ErrLastSystemAdmin):
		middleware.WriteError(w, 409, "LAST_SYSTEM_ADMIN", "last system administrator")
	case is(iam.ErrForbidden, domain.ErrForbidden, iam.ErrRealmDisabled, iam.ErrSystemRealmImmutable, policy.ErrPrivilegeEscalation, policy.ErrRealmDisabled, policy.ErrRealmMismatch, policy.ErrOutsideRealmScope, policy.ErrOutsideRoleScope, policy.ErrSystemRoleImmutable, domain.ErrPlatformReservedPermission, authz.ErrRootImmutable):
		middleware.WriteError(w, 403, "ERR_FORBIDDEN", "action forbidden")
	case is(domain.ErrNotFound, iam.ErrRealmNotFound, iam.ErrClientNotFound, iam.ErrIdPNotFound):
		middleware.WriteError(w, 404, "ERR_NOT_FOUND", "resource not found")
	case is(domain.ErrConflict, iam.ErrInvitationUnavailable, authz.ErrScopeAnchored, authz.ErrScopeMoveBlocked):
		middleware.WriteError(w, 409, "ERR_CONFLICT", "conflicting resource or policy version")
	case is(iam.ErrRateLimited):
		var rl iam.RateLimitError
		if errors.As(err, &rl) && rl.Retry > 0 {
			secs := int((rl.Retry + time.Second - 1) / time.Second)
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		middleware.WriteError(w, http.StatusTooManyRequests, "ERR_RATE_LIMITED", "too many requests")
	case is(httpx.ErrBodyTooLarge):
		middleware.WriteError(w, 413, "ERR_PAYLOAD_TOO_LARGE", "request body too large")
	case is(domain.ErrInvalid, httpx.ErrInvalidJSON, iam.ErrInvalidInvitation, iam.ErrInvalidClient, iam.ErrInvalidIdP, iam.ErrInvalidRealm, iam.ErrInvalidBoundary, iam.ErrInvalidRedirectURI, iam.ErrInvalidSPIFFEURI, policy.ErrInvalidPolicyWrite, policy.ErrInvalidCondition, policy.ErrRoleCycle, policy.ErrRoleScopeImmutable, policy.ErrScopeKindDisallowed, authz.ErrInvalidScopeKind, authz.ErrInvalidScopeID, authz.ErrInvalidScopePath, authz.ErrMaxDepthExceeded, authz.ErrScopeCycle):
		middleware.WriteError(w, 400, "ERR_INVALID", "invalid request")
	default:
		middleware.WriteError(w, 503, "ERR_SERVICE_UNAVAILABLE", "service unavailable")
	}
}
