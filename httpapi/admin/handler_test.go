package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

const fixturePassword = "Fixture-Only-Strong123!"

type fixture struct {
	rt     *fastiam.Runtime
	h      *Handler
	owner  id.Account
	token  string
	cookie *http.Cookie
}

func newFixture(t *testing.T, cfg *Config) *fixture {
	t.Helper()
	return newFixtureStore(t, cfg, memory.New())
}

func newFixtureStore(t *testing.T, cfg *Config, st store.Store) *fixture {
	t.Helper()
	rt, err := fastiam.NewSingleRealm(st, fastiam.SingleRealmConfig{SigningSecret: bytes.Repeat([]byte{0x42}, 48), Hasher: password.PBKDF2Hasher{Iterations: 1000}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rt.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx := context.Background()
	owner, _, err := rt.Identity.BootstrapSystemOwner(ctx, "admin@test.invalid", fixturePassword, "Admin")
	if err != nil {
		t.Fatal(err)
	}
	res, err := rt.Identity.Login(ctx, id.LoginInput{RealmID: id.SystemRealmID, Identifier: owner.Email, Password: fixturePassword, HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	c := Config{}
	if cfg != nil {
		c = *cfg
	}
	c.Runtime = rt
	h, err := NewHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{rt: rt, h: h, owner: owner, token: res.Token, cookie: res.Cookie}
}

func (f *fixture) do(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://console.test"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+f.token)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func TestAdminOpenAPIRegistry(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]struct {
			OperationID string
			Permission  string `json:"x-fastiam-required-permission"`
			StepUp      string `json:"x-fastiam-step-up-action"`
			Responses   map[string]json.RawMessage
		}
	}
	b, err := os.ReadFile("../../api/openapi/v1/admin.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	ops := map[string]route{}
	perms := map[string]bool{}
	for _, p := range PermissionDescriptors() {
		perms[p.Code] = true
	}
	for _, r := range routes {
		if _, dup := ops[r.pattern]; dup || !perms[r.permission] || r.handle == nil {
			t.Fatalf("invalid route/permission %s %s", r.pattern, r.permission)
		}
		ops[r.pattern] = r
	}
	for path, methods := range doc.Paths {
		for method, schema := range methods {
			if schema.OperationID == "" {
				continue
			}
			key := strings.ToUpper(method) + " " + strings.TrimPrefix(path, "/api/v1")
			if key == "GET /capabilities" || key == "GET /summary" {
				want := map[string]string{"GET /capabilities": "getCapabilities", "GET /summary": "getSummary"}[key]
				if schema.OperationID != want || schema.Permission != "" || schema.Responses["200"] == nil {
					t.Errorf("invalid discovery schema %s: %+v", key, schema)
				}
				continue
			}
			r, ok := ops[key]
			stepUp := map[string]string{"revokeAccountAccess": RevokeAccessAction, "rotateClientSecret": RotateSecretAction}[r.action]
			if !ok || r.action != schema.OperationID || schema.Permission != r.permission || schema.StepUp != stepUp || schema.Responses[strconv.Itoa(r.status)] == nil {
				t.Errorf("implementation mismatch: %s %s", key, schema.OperationID)
			}
			delete(ops, key)
		}
	}
	if len(ops) > 0 {
		t.Fatalf("undocumented operations: %v", ops)
	}
}

func TestAdminMountsAndCredentialBoundaries(t *testing.T) {
	off := false
	f := newFixture(t, &Config{Features: FeatureFlags{AllowScopesWrite: &off, AllowGroups: &off}})
	cases := []struct {
		method, path, body string
		headers            map[string]string
		want               int
	}{
		{"GET", "/accounts", "", nil, 200},
		{"GET", "/accounts", "", map[string]string{"Authorization": ""}, 401},
		{"GET", "/accounts", "", map[string]string{"X-FastUI-Realm": "other"}, 403},
		{"GET", "/accounts?realm_id=other", "", nil, 403},
		{"GET", "/accounts?limit=201", "", nil, 400},
		{"GET", "/realms", "", nil, 404},
		{"GET", "/groups", "", nil, 404},
		{"POST", "/scopes", "{}", nil, 405},
		{"GET", "/scopes", "", nil, 200},
		{"POST", "/accounts", `{"unexpected":true}`, nil, 400},
		{"POST", "/accounts", "{}", map[string]string{"Authorization": "", "Cookie": f.cookie.Name + "=" + f.token}, 403},
		{"GET", "/accounts", "", map[string]string{"Authorization": "", "Cookie": f.cookie.Name + "=" + f.token}, 200},
	}
	for _, tc := range cases {
		r := f.do(tc.method, tc.path, tc.body, tc.headers)
		if r.Code != tc.want {
			t.Errorf("%s %s: %d, want %d: %s", tc.method, tc.path, r.Code, tc.want, r.Body.String())
		}
		if r.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("cacheable: %s", tc.path)
		}
	}
	rt := f.rt
	if _, err := NewHandler(Config{Runtime: rt, HostSecurity: func(http.Handler) http.Handler { return nil }}); err == nil {
		t.Fatal("nil host handler accepted")
	}
	if _, err := NewHandler(Config{Runtime: rt, Mode: ModeSingleRealm, RealmRouting: RealmRoutingPath}); err == nil {
		t.Fatal("invalid realm config accepted")
	}
	var p id.Principal
	// This host adapter represents an already authenticated server-side context.
	// An absent/stale credential still fails, even if the host supplies an account.
	h, err := NewHandler(Config{Runtime: rt, HostSecurity: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(id.WithPrincipal(r.Context(), p)))
		})
	}})
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	p = id.Principal{AccountID: f.owner.ID, RealmID: id.SystemRealmID}
	if r := f.do("GET", "/accounts", "", nil); r.Code != 401 {
		t.Fatalf("incomplete: %d", r.Code)
	}
	p, _, err = rt.Identity.AuthenticateSession(context.Background(), id.SystemRealmID, f.token)
	if err != nil {
		t.Fatal(err)
	}
	if r := f.do("GET", "/accounts", "", nil); r.Code != 200 {
		t.Fatalf("verified host session: %d %s", r.Code, r.Body.String())
	}
	if err := rt.Store.RevokeSession(context.Background(), id.SystemRealmID, p.SessionID); err != nil {
		t.Fatal(err)
	}
	if r := f.do("GET", "/accounts", "", nil); r.Code != 401 {
		t.Fatalf("retired host session: %d", r.Code)
	}
}

func TestAdminRealmRoutingAndCommitEvents(t *testing.T) {
	for _, routing := range []RealmRouting{RealmRoutingHeader, RealmRoutingPath} {
		t.Run(string(routing), func(t *testing.T) {
			var events []MutationEvent
			f := newFixture(t, &Config{Mode: ModeMultiRealm, RealmRouting: routing, OnMutation: func(_ context.Context, ev MutationEvent) { events = append(events, ev) }})
			const realm = "localtest"
			if _, _, err := f.rt.Realms.SeedRealmIfAbsent(context.Background(), id.RealmSpec{ID: realm, Name: realm, RootScopeID: "root", Boundary: []string{"app:docs.*"}}); err != nil {
				t.Fatal(err)
			}
			path := "/accounts"
			hdr := map[string]string{"X-FastUI-Realm": realm}
			if routing == RealmRoutingPath {
				path = "/realms/" + realm + path
				hdr = nil
			}
			r := f.do("POST", path, `{"email":"reader@example.test","display_name":"Reader"}`, hdr)
			if r.Code != 201 {
				t.Fatalf("create: %d %s", r.Code, r.Body.String())
			}
			var created accountView
			if err := json.Unmarshal(r.Body.Bytes(), &created); err != nil || created.ID == "" {
				t.Fatalf("response: %v", err)
			}
			if len(events) != 1 || events[0].RealmID != realm || events[0].ResourceID != created.ID {
				t.Fatalf("committed event: %+v", events)
			}
			if _, err := f.rt.Store.GetAccount(context.Background(), realm, created.ID); err != nil {
				t.Fatal(err)
			}
			r = f.do("GET", path, "", hdr)
			if r.Code != 200 || !strings.Contains(r.Body.String(), created.ID) || strings.Contains(r.Body.String(), f.owner.Email) {
				t.Fatalf("realm accounts: %d %s", r.Code, r.Body.String())
			}
			if routing == RealmRoutingPath {
				if r = f.do("GET", path, "", map[string]string{"X-FastUI-Realm": "system"}); r.Code != 403 {
					t.Fatalf("ambiguous realm: %d", r.Code)
				}
			}
			r = f.do("POST", path, `{"email":"bad"}`, hdr)
			if r.Code != 400 || len(events) != 1 {
				t.Fatalf("rejected mutation: %d events=%d", r.Code, len(events))
			}
		})
	}
}

func TestHostSecurityNativeComposition(t *testing.T) {
	f := newFixture(t, nil)
	csrf, err := middleware.NewCSRF(middleware.CSRFConfig{})
	if err != nil {
		t.Fatal(err)
	}
	f.h, err = NewHandler(Config{Runtime: f.rt, HostSecurity: func(next http.Handler) http.Handler {
		return csrf(middleware.Authenticate(f.rt.Identity, id.NewRealmSet(id.SystemRealmID), true)(next))
	}})
	if err != nil {
		t.Fatal(err)
	}
	if r := f.do("GET", "/accounts", "", nil); r.Code != 200 {
		t.Fatalf("composed auth: %d %s", r.Code, r.Body.String())
	}
}

func TestFrozenFeaturesAndPostCommitNotification(t *testing.T) {
	allow := true
	calls := 0
	f := newFixture(t, &Config{Features: FeatureFlags{AllowInvitations: &allow}, OnMutation: func(context.Context, MutationEvent) { calls++; panic("broken observer") }})
	allow = false
	if f.h.Invitations() == nil {
		t.Fatal("mutating caller flags changed installed capabilities")
	}
	got := f.do("POST", "/accounts", `{"email":"observer@test.invalid","display_name":"Observer"}`, nil)
	if got.Code != 201 || calls != 1 {
		t.Fatalf("post-commit signal: code %d, count %d", got.Code, calls)
	}
	if list := f.do("GET", "/accounts", "", nil); list.Code != 200 || !strings.Contains(list.Body.String(), "observer@test.invalid") {
		t.Fatalf("committed user not found: %d", list.Code)
	}
}

func TestPurgeNotificationReportsCommittedOutcome(t *testing.T) {
	f := newFixture(t, nil)
	const id = "fixture-scope"
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/scopes", `{"id":"fixture-scope","parent_id":"root","name":"Fixture","kind":"project"}`, 201},
		{"DELETE", "/scopes/" + id, "", 204},
	} {
		if r := f.do(tc.method, tc.path, tc.body, nil); r.Code != tc.want {
			t.Fatalf("prepare %s: %d %s", tc.path, r.Code, r.Body.String())
		}
	}
	f.rt.Scopes.SetOnPurge(func(context.Context, []string) error { return errors.New("test sink unavailable") })
	r := f.do("DELETE", "/scopes/"+id+"/purge", "", nil)
	if r.Code != 500 || !strings.Contains(r.Body.String(), "ERR_PURGE_COMMITTED_NOTIFICATION_FAILED") {
		t.Fatalf("unknown purge outcome: %d %s", r.Code, r.Body.String())
	}
	if r := f.do("DELETE", "/scopes/"+id+"/purge", "", nil); r.Code != 404 {
		t.Fatalf("purge did not commit: %d", r.Code)
	}
}
