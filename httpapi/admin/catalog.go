package admin

import (
	"context"
	"maps"
	"net/http"
	"slices"

	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/httpx"
)

// Operation describes one route installed on a native admin handler.
// Path is a Go ServeMux pattern relative to the host's mount point. Permission
// is the initial realm-root permission, not an authorization decision: the
// handler also enforces current credentials, target scope, step-up and policy.
// Mutating describes writes to domain state, not HTTP method or HA eligibility.
type Operation struct {
	ID, Method, Path, Permission string
	Mutating                     bool
}

// Operations returns an independent snapshot of this handler's installed
// operations after mode, feature and realm-path selection. Hosts may use the
// catalog for discovery, but must not use it to grant access or elect writers.
func (h *Handler) Operations() []Operation {
	return slices.Clone(h.operations)
}

func (r route) describe(method, path string) Operation {
	mutating := method != http.MethodGet && method != http.MethodHead
	switch r.action {
	case "previewBinding", "previewGrant", "dryRunRole", "explainPolicyDecision", "testIdP":
		mutating = false
	}
	return Operation{ID: r.action, Method: method, Path: path, Permission: r.permission, Mutating: mutating}
}

// SelfDisplayPermissions reports the currently allowed realm-root permissions
// among the installed operations, solely for the authenticated caller's UI.
// The host must authenticate the original credential before calling it and
// must not populate the principal from caller-supplied identity fields.
// Only the fixed single-system-realm handler is supported. This is a snapshot
// of display eligibility, not authority to invoke an operation: target-specific
// policy, request guards, step-up and any writer fencing remain authoritative.
func (h *Handler) SelfDisplayPermissions(ctx context.Context) ([]string, error) {
	p, err := systemPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if h == nil || h.cfg.Mode != ModeSingleRealm || h.cfg.RealmID != id.SystemRealmID {
		return nil, iam.ErrForbidden
	}
	codes := make(map[string]struct{}, len(h.operations))
	for _, op := range h.operations {
		codes[op.Permission] = struct{}{}
	}
	out := make([]string, 0, len(codes))
	err = h.rt.Store.WithSnapshot(ctx, func(tx store.Store) error {
		realm, err := tx.GetRealm(ctx, id.SystemRealmID)
		if err != nil {
			return err
		}
		if !realm.Enabled || realm.RootScopeID == "" {
			return iam.ErrForbidden
		}
		p, err := h.rt.Identity.VerifyDeferredCredentialOnStore(ctx, tx, p, "")
		if err != nil {
			return err
		}
		reqs := make([]authz.PolicyRequest, 0, len(codes))
		for _, code := range slices.Sorted(maps.Keys(codes)) {
			reqs = append(reqs, authz.PolicyRequest{Principal: p, Permission: code, Target: authz.EvalTarget{ScopeID: realm.RootScopeID}})
		}
		// Same in-transaction policy check as request.require, batched in
		// one snapshot so a partial or failed result cannot escape.
		allowed, err := h.rt.Policy.CheckManyOnTx(ctx, tx, reqs)
		if err != nil {
			return err
		}
		if len(allowed) != len(reqs) {
			return iam.ErrForbidden
		}
		for i, ok := range allowed {
			if ok {
				out = append(out, reqs[i].Permission)
			}
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (h *Handler) serveSelfPermissions(w http.ResponseWriter, r *http.Request) {
	perms, err := h.SelfDisplayPermissions(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	if perms == nil {
		perms = []string{}
	}
	_ = httpx.WriteJSON(w, http.StatusOK, map[string]any{"permissions": perms})
}
