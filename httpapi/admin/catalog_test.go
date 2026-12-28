package admin

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

func TestInstalledOperations(t *testing.T) {
	off := false
	h := newFixture(t, &Config{Features: FeatureFlags{AllowGroups: &off, AllowScopesWrite: &off}}).h
	off = true // Changing the caller's flags cannot change installed routes.
	index := func(h *Handler) map[string]Operation {
		t.Helper()
		ops := make(map[string]Operation)
		for _, op := range h.Operations() {
			if op.ID == "" || op.Method == "" || op.Path == "" || op.Permission == "" || ops[op.ID].ID != "" {
				t.Fatalf("invalid or duplicate installed operation: %+v", op)
			}
			ops[op.ID] = op
		}
		return ops
	}
	ops := index(h)
	for _, id := range []string{"listRealms", "createRealm", "listGroups", "createGroup", "createScope", "purgeScope"} {
		if _, ok := ops[id]; ok {
			t.Errorf("disabled operation %q advertised", id)
		}
	}
	for _, want := range []Operation{
		{"listScopes", http.MethodGet, "/scopes", "scope:nodes.read", false},
		{"createAccount", http.MethodPost, "/accounts", "iam:accounts.write", true},
		{"dryRunRole", http.MethodPost, "/roles/dry-run", "iam:roles.write", false},
		{"previewBinding", http.MethodPost, "/bindings/preview", "iam:bindings.write", false},
		{"previewGrant", http.MethodPost, "/grants/preview", "iam:bindings.write", false},
		{"explainPolicyDecision", http.MethodPost, "/policy/explain", "iam:bindings.read", false},
	} {
		if got := ops[want.ID]; got != want {
			t.Errorf("%s: got %+v, want %+v", want.ID, got, want)
		}
	}
	snapshot := h.Operations()
	snapshot[0] = Operation{}
	if h.Operations()[0].ID == "" {
		t.Fatal("caller mutated the handler catalog")
	}

	multi := index(newFixture(t, &Config{Mode: ModeMultiRealm, RealmRouting: RealmRoutingPath}).h)
	if len(multi) != len(routes) || multi["listAccounts"].Path != "/realms/{realmId}/accounts" ||
		multi["listRealms"].Path != "/realms" || multi["listScopes"].Path != "/scopes" {
		t.Fatalf("invalid multi-realm installation: %d routes, accounts=%v, realms=%v, scopes=%v",
			len(multi), multi["listAccounts"], multi["listRealms"], multi["listScopes"])
	}
}

func TestSelfDisplayPermissions(t *testing.T) {
	off := false
	f := newFixture(t, &Config{Features: FeatureFlags{AllowGroups: &off}})
	ctx := t.Context()
	owner, _, err := f.rt.Identity.AuthenticateSession(ctx, id.SystemRealmID, f.token)
	if err != nil {
		t.Fatal(err)
	}
	ownerCtx := id.WithPrincipal(ctx, owner)
	h := f.h
	got, err := h.SelfDisplayPermissions(ownerCtx)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, op := range h.Operations() {
		if !slices.Contains(want, op.Permission) {
			want = append(want, op.Permission)
		}
	}
	slices.Sort(want)
	if !slices.Equal(got, want) || len(got) == 0 || slices.Contains(got, "iam:groups.read") {
		t.Fatalf("owner display permissions = %v, want %v", got, want)
	}

	realm, err := f.rt.Store.GetRealm(ctx, id.SystemRealmID)
	if err != nil {
		t.Fatal(err)
	}
	account := operation(t, f, "POST", "/accounts", map[string]any{"email": "reader@display.test", "display_name": "Reader"}, 201)
	accountID := account["id"].(string)
	if err := f.rt.Identity.SetPassword(ctx, realm.ID, accountID, fixturePassword); err != nil {
		t.Fatal(err)
	}
	role := operation(t, f, "POST", "/roles", map[string]any{"scope_id": realm.RootScopeID, "name": "Reader", "rules": map[string]string{
		"iam:accounts.read": "ALLOW", "iam:groups.read": "ALLOW",
	}}, 201)
	binding := operation(t, f, "POST", "/bindings", map[string]any{"scope_id": realm.RootScopeID, "role_id": role["id"], "subject_type": "account", "subject_id": accountID}, 201)
	session, err := f.rt.Identity.Login(ctx, id.LoginInput{RealmID: realm.ID, Identifier: "reader@display.test", Password: fixturePassword, HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	reader, _, err := f.rt.Identity.AuthenticateSession(ctx, realm.ID, session.Token)
	if err != nil {
		t.Fatal(err)
	}
	readerCtx := id.WithPrincipal(ctx, reader)
	before, err := f.rt.Store.PolicyVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := h.SelfDisplayPermissions(readerCtx); err != nil || !slices.Equal(got, []string{"iam:accounts.read"}) {
		t.Fatalf("limited actor display permissions = %v, %v", got, err)
	}
	after, err := f.rt.Store.PolicyVersion(ctx)
	if err != nil || before != after {
		t.Fatalf("read-only discovery mutated policy revision: %v to %v, %v", before, after, err)
	}
	limited := *f
	limited.token = session.Token
	requireOperationCode(t, limited.do("POST", "/accounts", `{"email":"denied@display.test"}`, nil), http.StatusForbidden, "ERR_FORBIDDEN")

	// The grant is read afresh on every call, even for the same session.
	operation(t, f, "DELETE", "/bindings/"+binding["id"].(string), nil, 204)
	if got, err := h.SelfDisplayPermissions(readerCtx); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("revoked grant display permissions = %v, %v", got, err)
	}
	if err := f.rt.Identity.RevokeSession(ctx, realm.ID, reader.SessionID); err != nil {
		t.Fatal(err)
	}
	if got, err := h.SelfDisplayPermissions(readerCtx); !errors.Is(err, iam.ErrUnauthorized) || got != nil {
		t.Fatalf("revoked session returned %v, %v", got, err)
	}
	if got, err := h.SelfDisplayPermissions(ctx); !errors.Is(err, iam.ErrUnauthorized) || got != nil {
		t.Fatalf("unauthenticated display returned %v, %v", got, err)
	}
	nonSystem := owner.Clone()
	nonSystem.RealmID = "other"
	if got, err := h.SelfDisplayPermissions(id.WithPrincipal(ctx, nonSystem)); !errors.Is(err, iam.ErrForbidden) || got != nil {
		t.Fatalf("non-system actor returned %v, %v", got, err)
	}
	multi, err := NewHandler(Config{Runtime: f.rt, Mode: ModeMultiRealm})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := multi.SelfDisplayPermissions(ownerCtx); !errors.Is(err, iam.ErrForbidden) || got != nil {
		t.Fatalf("multi-realm discovery unexpectedly allowed: %v, %v", got, err)
	}
}

type displaySnapshotFault struct {
	store.Store
	fault atomic.Bool
}

func (s *displaySnapshotFault) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	if err := s.Store.WithSnapshot(ctx, fn); err != nil {
		return err
	}
	if s.fault.Load() {
		return context.DeadlineExceeded
	}
	return nil
}

func TestSelfDisplayPermissionsDiscardsFailedSnapshot(t *testing.T) {
	st := &displaySnapshotFault{Store: memory.New()}
	f := newFixtureStore(t, nil, st)
	ctx := t.Context()
	p, _, err := f.rt.Identity.AuthenticateSession(ctx, id.SystemRealmID, f.token)
	if err != nil {
		t.Fatal(err)
	}
	ctx = id.WithPrincipal(ctx, p)
	if got, err := f.h.SelfDisplayPermissions(ctx); err != nil || len(got) == 0 {
		t.Fatalf("expected positive control, got %v, %v", got, err)
	}
	st.fault.Store(true)
	if got, err := f.h.SelfDisplayPermissions(ctx); !errors.Is(err, context.DeadlineExceeded) || got != nil {
		t.Fatalf("failed snapshot leaked permissions: %v, %v", got, err)
	}
}
