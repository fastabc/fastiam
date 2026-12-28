package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
)

func requireOperationCode(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var body struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != status || body.Code != code {
		t.Fatalf("status/code = %d/%s; want %d/%s", w.Code, body.Code, status, code)
	}
}

func TestOperationsSeparationOfAccountAndRoleAdministration(t *testing.T) {
	f := newFixture(t, nil)
	ctx := t.Context()
	realm, err := f.rt.Store.GetRealm(ctx, id.SystemRealmID)
	if err != nil {
		t.Fatal(err)
	}
	root := realm.RootScopeID
	admin := operation(t, f, "POST", "/accounts", map[string]any{"email": "directory.admin@example.test", "display_name": "Directory admin"}, 201)
	actorID := admin["id"].(string)
	if err := f.rt.Identity.SetPassword(ctx, realm.ID, actorID, fixturePassword); err != nil {
		t.Fatal(err)
	}
	operatorRole := operation(t, f, "POST", "/roles", map[string]any{"scope_id": root, "name": "Directory administration", "rules": map[string]string{"iam:accounts.read": "ALLOW", "iam:accounts.write": "ALLOW"}}, 201)
	readerRole := operation(t, f, "POST", "/roles", map[string]any{"scope_id": root, "name": "Reader", "rules": map[string]string{"iam:accounts.read": "ALLOW"}}, 201)
	operation(t, f, "POST", "/bindings", map[string]any{"scope_id": root, "role_id": operatorRole["id"], "subject_type": "account", "subject_id": actorID}, 201)
	session, err := f.rt.Identity.Login(ctx, id.LoginInput{RealmID: realm.ID, Identifier: admin["email"].(string), Password: fixturePassword, HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	limited := *f
	limited.token = session.Token

	// A directory administrator is authorized to manage a directory account,
	// not to assign roles without the independent bindings permission.
	user := operation(t, &limited, "POST", "/accounts", map[string]any{"email": "directory.user@example.test", "display_name": "Directory user"}, 201)
	operation(t, &limited, "POST", "/accounts/"+user["id"].(string)+"/reset-password", nil, 200)
	operation(t, &limited, "DELETE", "/accounts/"+user["id"].(string)+"/mfa", nil, 204)

	// Credential recovery hands over every assignment the target holds,
	// directly or through a group, so it cannot be used to take over a
	// more privileged account.
	ownerID := f.owner.ID
	operation(t, &limited, "POST", "/accounts/"+ownerID+"/reset-password", nil, 403)
	operation(t, &limited, "DELETE", "/accounts/"+ownerID+"/mfa", nil, 403)
	member := operation(t, f, "POST", "/accounts", map[string]any{"email": "group.member@example.test", "display_name": "Group member"}, 201)
	group := operation(t, f, "POST", "/groups", map[string]any{"scope_id": root, "name": "Role administrators"}, 201)
	roleAdmin := operation(t, f, "POST", "/roles", map[string]any{"scope_id": root, "name": "Role administration", "rules": map[string]string{"iam:bindings.write": "ALLOW"}}, 201)
	operation(t, f, "POST", "/bindings", map[string]any{"scope_id": root, "role_id": roleAdmin["id"], "subject_type": "group", "subject_id": group["id"]}, 201)
	operation(t, f, "POST", "/groups/"+group["id"].(string)+"/members", map[string]any{"account_ids": []string{member["id"].(string)}}, 204)
	operation(t, &limited, "POST", "/accounts/"+member["id"].(string)+"/reset-password", nil, 403)
	if creds, err := f.rt.Store.ListCredentials(ctx, realm.ID, ownerID, ""); err != nil || len(creds) == 0 {
		t.Fatalf("rejected recovery changed owner credentials: %d, %v", len(creds), err)
	}

	em := "reader.new@example.test"
	operation(t, &limited, "POST", "/accounts", map[string]any{"email": em, "display_name": "Reader", "role_id": readerRole["id"]}, 403)
	page, err := f.rt.Store.PageAccounts(ctx, store.AccountFilter{RealmID: realm.ID, Limit: 50, Search: em})
	if err != nil || page.Total != 0 {
		t.Fatalf("rejected directory operation persisted account: %d, %v", page.Total, err)
	}
}

func TestOperationsLastSystemAdminGuard(t *testing.T) {
	f := newFixture(t, nil)
	w := f.do("PATCH", "/accounts/"+f.owner.ID, `{"admin_state":"disabled"}`, nil)
	requireOperationCode(t, w, http.StatusConflict, "LAST_SYSTEM_ADMIN")
	owner, err := f.rt.Store.GetAccount(t.Context(), id.SystemRealmID, f.owner.ID)
	if err != nil || owner.AdminState != id.AccountAdminEnabled {
		t.Fatal("last administrator guard did not preserve account")
	}
	if w := f.do("GET", "/accounts", "", nil); w.Code != 200 {
		t.Fatalf("last administrator session interrupted: %d", w.Code)
	}
}

func TestOperationsNativeSecretRotation(t *testing.T) {
	f := newFixture(t, nil)
	created := operation(t, f, "POST", "/clients", map[string]any{"name": "Rotation fixture", "kind": "web", "redirect_uris": []string{"https://portal.example.test/callback"}}, 201)
	clientID := created["id"].(string)
	path := "/clients/" + clientID + "/rotate-secret"
	before, err := f.rt.Store.GetClient(t.Context(), id.SystemRealmID, clientID)
	if err != nil {
		t.Fatal(err)
	}
	requireOperationCode(t, f.do("POST", path, "", nil), http.StatusForbidden, "STEP_UP_REQUIRED")
	auth, err := identity.NewHandler(identity.Config{Auth: f.rt.Identity, RealmID: id.SystemRealmID})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"action": RotateSecretAction, "target_id": clientID, "password": fixturePassword})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "https://console.test/auth/step-up", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.token)
	res := httptest.NewRecorder()
	auth.ServeHTTP(res, req)
	var step iam.StepUpResult
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &step) != nil || step.Proof == "" || step.TargetID != clientID || step.Action != RotateSecretAction {
		t.Fatalf("step-up proof not issued: status %d", res.Code)
	}
	headers := map[string]string{iam.StepUpHeader: step.Proof}
	res = f.do("POST", path, "", headers)
	if res.Code != http.StatusOK {
		t.Fatalf("authenticated secret rotation status %d", res.Code)
	}
	after, err := f.rt.Store.GetClient(t.Context(), id.SystemRealmID, clientID)
	if err != nil || after.SecretHash == "" || before.SecretHash == after.SecretHash {
		t.Fatal("successful credential rotation did not update digest")
	}
	requireOperationCode(t, f.do("POST", path, "", headers), http.StatusForbidden, "STEP_UP_REQUIRED")
	unchanged, err := f.rt.Store.GetClient(t.Context(), id.SystemRealmID, clientID)
	if err != nil || unchanged.SecretHash != after.SecretHash {
		t.Fatal("single-use proof changed digest a second time")
	}
}

func TestOperationsScopeAndRealmValidation(t *testing.T) {
	f := newFixture(t, &Config{Mode: ModeMultiRealm, RealmRouting: RealmRoutingHeader})
	ctx := t.Context()
	first, err := f.rt.Scopes.CreateNode(ctx, authz.ScopeNode{ID: "first_scope", ParentID: authz.RootScopeID, Kind: "tenant", Slug: "first", Name: "First"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.rt.Scopes.CreateNode(ctx, authz.ScopeNode{ID: "second_scope", ParentID: authz.RootScopeID, Kind: "tenant", Slug: "second", Name: "Second"})
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct{ realm, scope string }{{"first", first.ID}, {"second", second.ID}} {
		if _, _, err := f.rt.Realms.SeedRealmIfAbsent(ctx, id.RealmSpec{ID: entry.realm, Name: entry.realm, RootScopeID: entry.scope, Boundary: []string{"app:docs.*"}}); err != nil {
			t.Fatal(err)
		}
	}

	header := map[string]string{"X-FastUI-Realm": "first"}
	body := `{"email":"scope.user@example.test","display_name":"Scope user","scope_id":"` + second.ID + `"}`
	requireOperationCode(t, f.do("POST", "/accounts", body, header), http.StatusForbidden, "ERR_FORBIDDEN")
	body = `{"email":"scope.user@example.test","display_name":"Scope user","scope_id":"` + first.ID + `"}`
	if w := f.do("POST", "/accounts", body, header); w.Code != http.StatusCreated {
		t.Fatalf("valid realm creation failed: %d %s", w.Code, w.Body.String())
	}
	operation(t, f, "PATCH", "/realms/first", map[string]any{"enabled": false}, 200)
	body = `{"email":"disabled.user@example.test","display_name":"Disabled realm user"}`
	requireOperationCode(t, f.do("POST", "/accounts", body, header), http.StatusForbidden, "ERR_FORBIDDEN")
	page, err := f.rt.Store.PageAccounts(ctx, store.AccountFilter{RealmID: "first", Limit: 50})
	if err != nil || page.Total != 1 {
		t.Fatalf("mismatched scope or disabled realm mutated accounts: %d, %v", page.Total, err)
	}
}
