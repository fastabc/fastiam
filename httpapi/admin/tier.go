package admin

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/httpx"
)

// Tier selects a predefined administrative capability profile.
type Tier string

const (
	TierSimple     Tier = "simple"     // Tier 1: single-realm, built-in roles only
	TierStandard   Tier = "standard"   // Tier 2: single-realm, custom RBAC + groups + IdP
	TierScoped     Tier = "scoped"     // Tier 3: single-realm, full scope tree + ABAC + grants + simulator
	TierEnterprise Tier = "enterprise" // Tier 4: multi-realm full stack
)

// CapabilitiesResponse describes installed administrative capabilities for UI
// pruning only. It never grants execution authority or writer eligibility.
type CapabilitiesResponse struct {
	Tier         Tier            `json:"tier"`
	Mode         Mode            `json:"mode"`
	RealmRouting RealmRouting    `json:"realm_routing"`
	Features     map[string]bool `json:"features"`
}

func boolPtr(v bool) *bool { return &v }

// TierPreset returns the default FeatureFlags for a known IAM Tier.
func TierPreset(t Tier) FeatureFlags {
	switch t {
	case TierSimple:
		return FeatureFlags{
			AllowGroups:          boolPtr(false),
			AllowRolesWrite:      boolPtr(false),
			AllowGrants:          boolPtr(false),
			AllowConditions:      boolPtr(false),
			AllowScopes:          boolPtr(false),
			AllowScopesWrite:     boolPtr(false),
			AllowClients:         boolPtr(false),
			AllowIdPs:            boolPtr(false),
			AllowInvitations:     boolPtr(true),
			AllowAuthPolicy:      boolPtr(false),
			AllowAuthPolicyWrite: boolPtr(false),
			AllowSimulator:       boolPtr(false),
		}
	case TierStandard:
		return FeatureFlags{
			AllowGroups:          boolPtr(true),
			AllowRolesWrite:      boolPtr(true),
			AllowGrants:          boolPtr(false),
			AllowConditions:      boolPtr(false),
			AllowScopes:          boolPtr(false),
			AllowScopesWrite:     boolPtr(false),
			AllowClients:         boolPtr(false),
			AllowIdPs:            boolPtr(true),
			AllowInvitations:     boolPtr(true),
			AllowAuthPolicy:      boolPtr(true),
			AllowAuthPolicyWrite: boolPtr(true),
			AllowSimulator:       boolPtr(false),
		}
	case TierScoped, TierEnterprise:
		return FeatureFlags{
			AllowGroups:          boolPtr(true),
			AllowRolesWrite:      boolPtr(true),
			AllowGrants:          boolPtr(true),
			AllowConditions:      boolPtr(true),
			AllowScopes:          boolPtr(true),
			AllowScopesWrite:     boolPtr(true),
			AllowClients:         boolPtr(true),
			AllowIdPs:            boolPtr(true),
			AllowInvitations:     boolPtr(true),
			AllowAuthPolicy:      boolPtr(true),
			AllowAuthPolicyWrite: boolPtr(true),
			AllowSimulator:       boolPtr(true),
		}
	default:
		off := false
		return FeatureFlags{
			AllowGroups:          &off,
			AllowRolesWrite:      &off,
			AllowGrants:          &off,
			AllowConditions:      &off,
			AllowScopes:          &off,
			AllowScopesWrite:     &off,
			AllowClients:         &off,
			AllowIdPs:            &off,
			AllowInvitations:     &off,
			AllowAuthPolicy:      &off,
			AllowAuthPolicyWrite: &off,
			AllowSimulator:       &off,
		}
	}
}

func mergeBool(override, base *bool) *bool {
	if override != nil {
		v := *override
		return &v
	}
	if base != nil {
		v := *base
		return &v
	}
	return boolPtr(true)
}

func resolveFeatures(cfg Config) (Tier, Mode, FeatureFlags, error) {
	mode := cfg.Mode
	tier := cfg.Tier
	var base FeatureFlags

	if tier == "" {
		if mode == "" {
			mode = ModeSingleRealm
		}
		if mode == ModeMultiRealm {
			tier = TierEnterprise
		} else {
			tier = TierScoped
		}
		base = TierPreset(tier)
	} else {
		switch tier {
		case TierSimple, TierStandard, TierScoped:
			if mode == "" {
				mode = ModeSingleRealm
			}
			if mode == ModeMultiRealm {
				return "", "", FeatureFlags{}, errors.New("httpapi/admin: multi_realm mode requires enterprise tier")
			}
		case TierEnterprise:
			if mode == "" {
				mode = ModeMultiRealm
			}
			if mode != ModeMultiRealm {
				return "", "", FeatureFlags{}, errors.New("httpapi/admin: enterprise tier requires multi_realm mode")
			}
		default:
			return "", "", FeatureFlags{}, errors.New("httpapi/admin: unknown tier")
		}
		base = TierPreset(tier)
	}

	out := FeatureFlags{
		AllowGroups:          mergeBool(cfg.Features.AllowGroups, base.AllowGroups),
		AllowRolesWrite:      mergeBool(cfg.Features.AllowRolesWrite, base.AllowRolesWrite),
		AllowGrants:          mergeBool(cfg.Features.AllowGrants, base.AllowGrants),
		AllowConditions:      mergeBool(cfg.Features.AllowConditions, base.AllowConditions),
		AllowScopes:          mergeBool(cfg.Features.AllowScopes, base.AllowScopes),
		AllowScopesWrite:     mergeBool(cfg.Features.AllowScopesWrite, base.AllowScopesWrite),
		AllowClients:         mergeBool(cfg.Features.AllowClients, base.AllowClients),
		AllowIdPs:            mergeBool(cfg.Features.AllowIdPs, base.AllowIdPs),
		AllowInvitations:     mergeBool(cfg.Features.AllowInvitations, base.AllowInvitations),
		AllowAuthPolicy:      mergeBool(cfg.Features.AllowAuthPolicy, base.AllowAuthPolicy),
		AllowAuthPolicyWrite: mergeBool(cfg.Features.AllowAuthPolicyWrite, base.AllowAuthPolicyWrite),
		AllowSimulator:       mergeBool(cfg.Features.AllowSimulator, base.AllowSimulator),
	}

	// Enforce dependent capability caps fail-closed.
	if !enabled(out.AllowScopes) {
		out.AllowScopesWrite = boolPtr(false)
	}
	if !enabled(out.AllowAuthPolicy) {
		out.AllowAuthPolicyWrite = boolPtr(false)
	}
	if !enabled(out.AllowRolesWrite) {
		out.AllowConditions = boolPtr(false)
	}
	return tier, mode, out.freeze(), nil
}

func (h *Handler) capabilitiesResponse() CapabilitiesResponse {
	f := h.cfg.Features
	return CapabilitiesResponse{
		Tier:         h.cfg.Tier,
		Mode:         h.cfg.Mode,
		RealmRouting: h.cfg.RealmRouting,
		Features: map[string]bool{
			"groups":            enabled(f.AllowGroups),
			"roles_write":       enabled(f.AllowRolesWrite),
			"grants":            enabled(f.AllowGrants),
			"conditions":        enabled(f.AllowConditions),
			"scopes":            enabled(f.AllowScopes),
			"scopes_write":      enabled(f.AllowScopesWrite),
			"clients":           enabled(f.AllowClients),
			"idps":              enabled(f.AllowIdPs),
			"invitations":       enabled(f.AllowInvitations),
			"auth_policy":       enabled(f.AllowAuthPolicy),
			"auth_policy_write": enabled(f.AllowAuthPolicyWrite),
			"simulator":         enabled(f.AllowSimulator),
			"realms":            h.cfg.Mode == ModeMultiRealm,
			"sessions":          true,
			"audit":             true,
		},
	}
}

func (h *Handler) serveCapabilities(w http.ResponseWriter, r *http.Request) {
	p, err := systemPrincipal(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	values := r.Header.Values("X-FastUI-Realm")
	if len(values) > 1 {
		writeError(w, iam.ErrForbidden)
		return
	}
	header := strings.TrimSpace(r.Header.Get("X-FastUI-Realm"))
	query := r.URL.Query()
	for _, vs := range query {
		if len(vs) > 1 {
			writeError(w, domain.ErrInvalid)
			return
		}
	}
	selector := query.Get("realm_id")
	target := h.cfg.RealmID
	if h.cfg.Mode == ModeMultiRealm {
		if path := r.PathValue("realmId"); path != "" {
			target = path
		} else if header != "" {
			target = header
		} else if selector != "" {
			target = selector
		}
	}
	if header != "" && header != target || selector != "" && selector != target {
		writeError(w, iam.ErrForbidden)
		return
	}

	readPerms := make([]string, 0, len(h.operations))
	seen := make(map[string]struct{}, len(h.operations))
	for _, op := range h.operations {
		if op.Mutating || strings.HasSuffix(op.Permission, ".write") || strings.HasSuffix(op.Permission, ".delete") {
			continue
		}
		if _, ok := seen[op.Permission]; ok {
			continue
		}
		seen[op.Permission] = struct{}{}
		readPerms = append(readPerms, op.Permission)
	}
	slices.Sort(readPerms)

	ctx := domain.WithRequestMeta(r.Context(), middleware.RequestMetaForRequest(r))
	err = h.rt.Store.WithSnapshot(ctx, func(tx store.Store) error {
		realm, err := tx.GetRealm(ctx, target)
		if err != nil {
			return err
		}
		actor, err := h.rt.Identity.VerifyDeferredCredentialOnStore(ctx, tx, p, "")
		if err != nil {
			return err
		}
		if len(readPerms) == 0 {
			return iam.ErrForbidden
		}
		reqs := make([]authz.PolicyRequest, 0, len(readPerms))
		for _, code := range readPerms {
			reqs = append(reqs, authz.PolicyRequest{Principal: actor, Permission: code, Target: authz.EvalTarget{ScopeID: realm.RootScopeID}})
		}
		allowed, err := h.rt.Policy.CheckManyOnTx(ctx, tx, reqs)
		if err != nil {
			return err
		}
		for _, ok := range allowed {
			if ok {
				return nil
			}
		}
		return iam.ErrForbidden
	})
	if err != nil {
		writeError(w, err)
		return
	}
	_ = httpx.WriteJSON(w, http.StatusOK, h.capabilitiesResponse())
}
