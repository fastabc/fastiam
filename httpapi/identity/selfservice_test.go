package identity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/admin"
	httpid "github.com/fastabc/fastiam/httpapi/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

const selfOrigin = "https://self.test"
const selfPass = "StrongPass-2026!"
const selfLogin = `{"identifier":"owner@self.test","password":"StrongPass-2026!"}`

type selfFixture struct {
	t     *testing.T
	st    store.Store
	auth  *iam.AuthService
	owner id.Account
	cfg   httpid.Config
}

func newSelfFixture(t *testing.T) selfFixture {
	t.Helper()
	return newSelfFixtureWithStore(t, memory.New())
}

func newSelfFixtureWithStore(t *testing.T, st store.Store) selfFixture {
	t.Helper()
	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{SigningKeyID: "test", SigningSecret: bytes.Repeat([]byte{'s'}, 48), Hasher: password.PBKDF2Hasher{Iterations: 1000}})
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := auth.BootstrapSystemOwner(t.Context(), "owner@self.test", selfPass, "Owner")
	if err != nil {
		t.Fatal(err)
	}
	return selfFixture{t, st, auth, owner, httpid.Config{RealmID: id.SystemRealmID, Auth: auth}}
}

func (f selfFixture) handler() http.Handler {
	f.t.Helper()
	h, err := httpid.NewHandler(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return h
}

func (f selfFixture) call(h http.Handler, method, url, origin, body string, cookie *http.Cookie, bearer string, want int) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, url, strings.NewReader(body))
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		var e struct{ Code string }
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		f.t.Fatalf("%s %s: status=%d code=%s want=%d", method, url, w.Code, e.Code, want)
	}
	return w
}

func selfCookie(t *testing.T, r *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookies := r.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookie count=%d", len(cookies))
	}
	c := cookies[0]
	if c.Value == "" || !strings.HasPrefix(c.Name, "__Host-") || !c.HttpOnly || !c.Secure || c.Domain != "" || c.Path != "/" || c.SameSite != http.SameSiteLaxMode {
		t.Fatal("invalid secure session cookie")
	}
	if strings.Contains(r.Body.String(), c.Value) || strings.Contains(r.Body.String(), "\"token\":") {
		t.Fatal("session token must not appear in response body")
	}
	return c
}

func TestCookieOnlySelfServiceHTTP(t *testing.T) {
	f := newSelfFixture(t)
	f.cfg.CookieOnly = true
	f.cfg.EnableProfileWrite = true
	f.cfg.EnablePasswordChange = true
	f.cfg.DisablePersonalTokens = true
	f.cfg.AvatarHosts = []string{"images.self.test"}
	h := f.handler()
	login := selfOrigin + "/auth/login"
	me := selfOrigin + "/auth/me"
	change := selfOrigin + "/auth/password/change"
	f.call(h, "POST", "http://self.test/auth/login", "", selfLogin, nil, "", 503)
	old := selfCookie(t, f.call(h, "POST", login, "", selfLogin, nil, "", 200))
	second := selfCookie(t, f.call(h, "POST", login, "", selfLogin, nil, "", 200))
	f.call(h, "PATCH", me, "", `{"display_name":"New"}`, old, "", 403)
	f.call(h, "PATCH", me, selfOrigin, `{"avatar_url":"https://unknown.test/pic"}`, old, "", 400)
	f.call(h, "PATCH", me, selfOrigin, `{"avatar_url":"javascript:alert(0)"}`, old, "", 400)
	f.call(h, "PATCH", me, selfOrigin, `{"display_name":"New","attributes":{"admin":"yes"}}`, old, "", 400)
	f.call(h, "PATCH", me, selfOrigin, `{"display_name":"New","avatar_url":"https://images.self.test/pic"}`, old, "", 200)
	f.call(h, "PATCH", me, selfOrigin, `{"avatar_url":"preset:green"}`, old, "", 200)
	var profile struct {
		DisplayName string `json:"display_name"`
		Avatar      string `json:"avatar_url"`
	}
	r := f.call(h, "GET", me, "", "", old, "", 200)
	if err := json.Unmarshal(r.Body.Bytes(), &profile); err != nil || profile.DisplayName != "New" || profile.Avatar != "preset:green" {
		t.Fatal("updated profile not persisted")
	}
	f.call(h, "POST", change, selfOrigin, `{"current_password":"wrong","new_password":"GoodNewPass-2026!"}`, old, "", 401)
	f.call(h, "POST", change, selfOrigin, `{"current_password":"StrongPass-2026!","new_password":"1"}`, old, "", 400)
	r = f.call(h, "POST", change, selfOrigin, `{"current_password":"StrongPass-2026!","new_password":"GoodNewPass-2026!"}`, old, "", 204)
	rotated := selfCookie(t, r)
	if !rotated.Expires.Equal(old.Expires) || r.Body.Len() != 0 || rotated.Value == old.Value {
		t.Fatal("rotated session must retain absolute expiry without exposing the old token")
	}
	f.call(h, "GET", me, "", "", old, "", 401)
	f.call(h, "GET", me, "", "", second, "", 401)
	f.call(h, "GET", me, "", "", rotated, "", 200)
	f.call(h, "POST", login, "", selfLogin, nil, "", 401)
	selfCookie(t, f.call(h, "POST", login, "", `{"identifier":"owner@self.test","password":"GoodNewPass-2026!"}`, nil, "", 200))
	f.call(h, "GET", selfOrigin+"/auth/tokens", "", "", rotated, "", 404)
}

func TestBearerPasswordRotationReturnsReplacement(t *testing.T) {
	f := newSelfFixture(t)
	f.cfg.EnablePasswordChange = true
	h := f.handler()
	var before, after struct{ Token string }
	res := f.call(h, "POST", selfOrigin+"/auth/login", "", selfLogin, nil, "", 200)
	if err := json.Unmarshal(res.Body.Bytes(), &before); err != nil || before.Token == "" {
		t.Fatal("missing initial bearer")
	}
	res = f.call(h, "POST", selfOrigin+"/auth/password/change", "", `{"current_password":"StrongPass-2026!","new_password":"GoodNewPass-2026!"}`, nil, before.Token, 200)
	if err := json.Unmarshal(res.Body.Bytes(), &after); err != nil || after.Token == "" || after.Token == before.Token {
		t.Fatal("missing rotated bearer")
	}
	f.call(h, "GET", selfOrigin+"/auth/me", "", "", nil, before.Token, 401)
	f.call(h, "GET", selfOrigin+"/auth/me", "", "", nil, after.Token, 200)
}

func TestInviteOnlyRegistrationChecksAuthorityAtRedemption(t *testing.T) {
	st := &sessionWriteFault{Store: memory.New()}
	f := newSelfFixtureWithStore(t, st)
	f.cfg.CookieOnly = true
	f.cfg.DisableSelfRegister = true
	raw := iam.NewInvitationService(f.auth)
	f.cfg.Invitations = raw
	if _, err := httpid.NewHandler(f.cfg); err == nil {
		t.Fatal("must reject raw invitations without an authorization policy")
	}
	allowed := true
	bound := raw.WithAuthorizer(func(ctx context.Context, tx store.Store, actor id.Principal, realm, scope, role string) error {
		if actor.AccountID != f.owner.ID || actor.RealmID != id.SystemRealmID || realm != id.SystemRealmID || scope != authz.RootScopeID || !allowed {
			return iam.ErrForbidden
		}
		return nil
	})
	f.cfg.Invitations = bound
	h := f.handler()
	f.call(h, "POST", selfOrigin+"/auth/register", "", `{"email":"new@self.test","password":"GoodNewPass-2026!"}`, nil, "", 403)
	cookie := selfCookie(t, f.call(h, "POST", selfOrigin+"/auth/login", "", selfLogin, nil, "", 200))
	p, _, err := f.auth.AuthenticateSession(t.Context(), id.SystemRealmID, cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	role := authz.PolicyRole{ID: "role_viewer_test", RealmID: id.SystemRealmID, ScopeID: authz.RootScopeID, Name: "Viewer", Rules: map[string]authz.Effect{"app:data.read": authz.EffectAllow}}
	if err := f.st.UpsertRole(t.Context(), role); err != nil {
		t.Fatal(err)
	}
	_, proof, err := bound.Create(id.WithPrincipal(t.Context(), p), id.InvitationSpec{RealmID: id.SystemRealmID, ScopeID: authz.RootScopeID, RoleID: role.ID, Email: "new@self.test"})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]string{"invite_token": proof, "password": "GoodNewPass-2026!"})
	url := selfOrigin + "/auth/invitations/register"
	f.call(h, "POST", "http://self.test/auth/invitations/register", "", string(data), nil, "", 503)
	allowed = false
	f.call(h, "POST", url, "", string(data), nil, "", 400)
	if _, err := f.st.GetAccountByEmail(t.Context(), id.SystemRealmID, "new@self.test"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("rejected invitation should not create account: %v", err)
	}
	allowed = true
	st.reject = true
	before, err := st.PolicyVersion(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f.call(h, "POST", url, "", string(data), nil, "", 503)
	assertRegistrationRollback(t, st, "new@self.test", before)
	st.reject = false
	newCookie := selfCookie(t, f.call(h, "POST", url, "", string(data), nil, "", 201))
	f.call(h, "GET", selfOrigin+"/auth/me", "", "", newCookie, "", 200)
	f.call(h, "POST", url, "", string(data), nil, "", 400)
	acc, err := f.st.GetAccountByEmail(t.Context(), id.SystemRealmID, "new@self.test")
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := f.st.ListBindingsByScopes(t.Context(), id.SystemRealmID, []string{authz.RootScopeID})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bindings {
		if b.RoleID == role.ID && b.SubjectID == acc.ID {
			return
		}
	}
	t.Fatal("invited account did not receive its role")
}

// sessionWriteFault injects a regular storage error at the final session write
// inside the real memory transaction, after credentials and bindings are ready.
type sessionWriteFault struct {
	store.Store
	reject bool
}
type sessionWriteFailedTx struct{ store.Store }

func (s sessionWriteFailedTx) CreateSession(context.Context, id.Session) error {
	return errors.New("injected session store failure")
}
func (s *sessionWriteFault) WithPolicyTx(ctx context.Context, fn func(store.Store) error) (int64, error) {
	return s.Store.WithPolicyTx(ctx, func(tx store.Store) error {
		if s.reject {
			return fn(sessionWriteFailedTx{tx})
		}
		return fn(tx)
	})
}
func assertRegistrationRollback(t *testing.T, st store.Store, email string, before int64) {
	t.Helper()
	if _, err := st.GetAccountByEmail(t.Context(), id.SystemRealmID, email); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("account was not rolled back: %v", err)
	}
	if after, err := st.PolicyVersion(t.Context()); err != nil || after != before {
		t.Fatalf("rolled back registration advanced policy revision %d -> %d: %v", before, after, err)
	}
}

func TestPublicCookieRegistrationRollbackAndRetry(t *testing.T) {
	st := &sessionWriteFault{Store: memory.New()}
	f := newSelfFixtureWithStore(t, st)
	rm, err := st.GetRealm(t.Context(), id.SystemRealmID)
	if err != nil {
		t.Fatal(err)
	}
	rm.AuthPolicy.SelfRegisterEnabled = true
	if _, err := f.auth.Realms().UpdateRealm(t.Context(), rm); err != nil {
		t.Fatal(err)
	}
	f.cfg.CookieOnly = true
	h := f.handler()
	url := selfOrigin + "/auth/register"
	body := `{"email":"public@self.test","password":"GoodNewPass-2026!"}`
	before, err := st.PolicyVersion(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f.call(h, "POST", "http://self.test/auth/register", "", body, nil, "", 503)
	assertRegistrationRollback(t, st, "public@self.test", before)
	f.call(h, "POST", url, "", `{"email":"public@self.test","password":"GoodNewPass-2026!","invite_token":"unused"}`, nil, "", 400)
	st.reject = true
	f.call(h, "POST", url, "", body, nil, "", 503)
	assertRegistrationRollback(t, st, "public@self.test", before)
	st.reject = false
	cookie := selfCookie(t, f.call(h, "POST", url, "", body, nil, "", 201))
	f.call(h, "GET", selfOrigin+"/auth/me", "", "", cookie, "", 200)
}

// Exercise the documented host assembly instead of teaching hosts to mint a
// separate, unguarded InvitationService just for the registration endpoint.
func TestAdminInviteToCookieOnlyIdentity(t *testing.T) {
	ctx := t.Context()
	rt, err := fastiam.NewSingleRealm(memory.New(), fastiam.SingleRealmConfig{SigningSecret: bytes.Repeat([]byte{'f'}, 48), Hasher: password.PBKDF2Hasher{Iterations: password.MinPBKDF2Iterations}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rt.Close(); err != nil {
			t.Error(err)
		}
	})
	owner, _, err := rt.Identity.BootstrapSystemOwner(ctx, "owner@self.test", selfPass, "Owner")
	if err != nil {
		t.Fatal(err)
	}
	a, err := admin.NewHandler(admin.Config{Runtime: rt})
	if err != nil {
		t.Fatal(err)
	}
	f := selfFixture{t: t, st: rt.Store, auth: rt.Identity, owner: owner, cfg: httpid.Config{Auth: rt.Identity, RealmID: id.SystemRealmID, CookieOnly: true, DisableSelfRegister: true, Invitations: a.Invitations()}}
	h := f.handler()
	ownerCookie := selfCookie(t, f.call(h, "POST", selfOrigin+"/auth/login", "", selfLogin, nil, "", 200))
	r := f.call(a, "POST", selfOrigin+"/invitations", selfOrigin, `{"scope_id":"root","email":"member@self.test","max_uses":1}`, ownerCookie, "", 201)
	var invite struct {
		URL string `json:"invite_url"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &invite); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(invite.URL)
	if err != nil {
		t.Fatal("invalid invitation URL")
	}
	values, err := url.ParseQuery(u.Fragment)
	if err != nil || values.Get("invite_token") == "" {
		t.Fatal("missing invitation proof")
	}
	body, _ := json.Marshal(map[string]string{"invite_token": values.Get("invite_token"), "password": selfPass})
	cookie := selfCookie(t, f.call(h, "POST", selfOrigin+"/auth/invitations/register", "", string(body), nil, "", 201))
	f.call(h, "GET", selfOrigin+"/auth/me", "", "", cookie, "", 200)
	f.call(h, "POST", selfOrigin+"/auth/invitations/register", "", string(body), nil, "", 400)
}
