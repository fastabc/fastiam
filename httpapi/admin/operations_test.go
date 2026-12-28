package admin

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	da "github.com/fastabc/fastiam/domain/audit"
	id "github.com/fastabc/fastiam/domain/identity"
)

func operation(t *testing.T, f *fixture, method, path string, input any, want int) map[string]any {
	t.Helper()
	var body []byte
	if input != nil {
		var err error
		body, err = json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
	}
	w := f.do(method, path, string(body), nil)
	if w.Code != want {
		t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body.String())
	}
	if w.Code == 204 {
		return nil
	}
	var response map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	return response
}

// The admin directory contains both human and service accounts. The retired
// /users route must never become a second path around the same policy.
func TestAccountDirectoryHumanAndService(t *testing.T) {
	f := newFixture(t, nil)
	for _, kind := range []string{"human", "service"} {
		t.Run(kind, func(t *testing.T) {
			a := operation(t, f, "POST", "/accounts", map[string]any{
				"kind": kind, "email": kind + "@account.test", "display_name": "Directory " + kind,
			}, 201)
			key, ok := a["id"].(string)
			if !ok || key == "" || a["kind"] != kind {
				t.Fatalf("create %s: %v", kind, a)
			}
			patched := operation(t, f, "PATCH", "/accounts/"+key, map[string]any{"display_name": "Updated " + kind}, 200)
			if patched["id"] != key || patched["kind"] != kind {
				t.Fatalf("patch %s: %v", kind, patched)
			}
			page := operation(t, f, "GET", "/accounts?kind="+kind, nil, 200)
			rows, ok := page["items"].([]any)
			if !ok {
				t.Fatalf("list %s: %v", kind, page)
			}
			found := false
			for _, row := range rows {
				account, ok := row.(map[string]any)
				if !ok || account["kind"] != kind {
					t.Fatalf("foreign kind in filtered account list: %v", row)
				}
				if account["id"] == key {
					found = true
				}
			}
			if !found {
				t.Fatalf("created %s account absent from directory", kind)
			}
		})
	}
	for _, tc := range [][2]string{{"GET", "/users"}, {"POST", "/users"}, {"PATCH", "/users/old"}} {
		if w := f.do(tc[0], tc[1], "{}", nil); w.Code != 404 {
			t.Errorf("retired %s %s: %d", tc[0], tc[1], w.Code)
		}
	}
}

func TestOperationsIdPMetadataPatch(t *testing.T) {
	f := newFixture(t, nil)
	ldapPath := "/idps/testdirectory"
	bindDN := "cn=reader,dc=test,dc=invalid"
	synthetic := "directory-fixture-only"
	operation(t, f, "PATCH", ldapPath, map[string]any{"kind": "ldap", "name": "Directory", "auto_register": true, "config": map[string]any{
		"host": "directory.example.test", "base_dn": "dc=test,dc=invalid", "bind_dn": bindDN, "bind_password": synthetic,
	}}, 200)
	got := operation(t, f, "PATCH", ldapPath, map[string]any{"enabled": true}, 200)
	public, _ := got["public_config"].(map[string]any)
	if got["name"] != "Directory" || got["auto_register"] != true || got["has_secret"] != true || public["bind_dn"] != bindDN {
		t.Fatal("partial LDAP update lost metadata")
	}
	saved, err := f.rt.Store.GetIdentityProvider(t.Context(), id.SystemRealmID, "testdirectory")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := f.rt.Identity.IdPs().DecryptLDAPConfig(saved)
	if err != nil || cfg.BindPassword != synthetic || cfg.BindDN != bindDN || !cfg.UseTLS || cfg.Port != 636 || !cfg.Enabled {
		t.Fatal("stored LDAP configuration did not survive metadata patch")
	}
	res := f.do("GET", "/idps", "", nil)
	if res.Code != 200 || strings.Contains(res.Body.String(), synthetic) || strings.Contains(res.Body.String(), "config_cipher") {
		t.Fatal("unexpected identity-provider public response")
	}

	path := "/idps/github"
	operation(t, f, "PATCH", path, map[string]any{"preset": "github", "client_id": "fixture-client", "client_secret": "fixture-oauth-secret", "allowed_domains": []string{"example.test"}, "auto_register": true}, 200)
	operation(t, f, "PATCH", path, map[string]any{"name": "Renamed"}, 200)
	saved, err = f.rt.Store.GetIdentityProvider(t.Context(), id.SystemRealmID, "github")
	if err != nil {
		t.Fatal(err)
	}
	oauth, err := f.rt.Identity.IdPs().DecryptOAuthConfig(saved)
	if err != nil || oauth.ClientID != "fixture-client" || oauth.ClientSecret != "fixture-oauth-secret" || len(oauth.AllowedDomains) != 1 || !saved.AutoRegister {
		t.Fatal("stored OAuth configuration did not survive metadata patch")
	}
	operation(t, f, "PATCH", path, map[string]any{"config": map[string]any{"allowed_domains": []string{}}, "auto_register": false}, 200)
	saved, err = f.rt.Store.GetIdentityProvider(t.Context(), id.SystemRealmID, "github")
	if err != nil {
		t.Fatal(err)
	}
	oauth, err = f.rt.Identity.IdPs().DecryptOAuthConfig(saved)
	if err != nil || len(oauth.AllowedDomains) != 0 || oauth.ClientSecret == "" || saved.AutoRegister {
		t.Fatal("explicit clearing was not applied")
	}
}

func TestOperationsAssignmentAndMembership(t *testing.T) {
	f := newFixture(t, nil)
	ctx := t.Context()
	realm, err := f.rt.Store.GetRealm(ctx, id.SystemRealmID)
	if err != nil {
		t.Fatal(err)
	}
	root := realm.RootScopeID
	g := operation(t, f, "POST", "/groups", map[string]any{"scope_id": root, "name": "Editors"}, 201)
	groupID := g["id"].(string)
	u := operation(t, f, "POST", "/accounts", map[string]any{"email": "reader@example.test", "display_name": "Reader", "group_ids": []string{groupID}}, 201)
	userID := u["id"].(string)
	members := operation(t, f, "GET", "/groups/"+groupID+"/members", nil, 200)["items"].([]any)
	if len(members) != 1 || members[0].(map[string]any)["id"] != userID {
		t.Fatal("group membership not persisted")
	}
	r := operation(t, f, "POST", "/roles", map[string]any{"scope_id": root, "name": "Account reader", "rules": map[string]string{"iam:accounts.read": "ALLOW"}}, 201)
	body := map[string]any{"scope_id": root, "subject_type": "group", "subject_id": groupID, "role_id": r["id"], "inheritable": true}
	before, err := f.rt.Store.PolicyVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	operation(t, f, "POST", "/bindings/preview", body, 200)
	after, err := f.rt.Store.PolicyVersion(ctx)
	if err != nil || before != after {
		t.Fatal("assignment preview mutated policy version")
	}
	operation(t, f, "POST", fmt.Sprintf("/bindings?expected_policy_version=%d", before), body, 201)
	p := operation(t, f, "GET", "/bindings?include_inherited_subjects=true&subject_type=account&subject_id="+userID+"&scope_id="+root, nil, 200)
	found := false
	for _, row := range p["items"].([]any) {
		b := row.(map[string]any)
		if b["role_id"] == r["id"] && b["inherited_subject"] == true {
			found = true
		}
	}
	if !found {
		t.Fatal("effective group assignment absent")
	}
	operation(t, f, "DELETE", "/groups/"+groupID+"/members", map[string]any{"account_ids": []string{userID}}, 204)
	members = operation(t, f, "GET", "/groups/"+groupID+"/members", nil, 200)["items"].([]any)
	if len(members) != 0 {
		t.Fatal("group membership not removed")
	}
}

func TestLoginEventPageEnrichment(t *testing.T) {
	var lookups int
	f := newFixture(t, &Config{GeoLookup: func(ip string) *id.SessionGeo {
		lookups++
		return &id.SessionGeo{City: "City-" + ip}
	}})
	now := time.Now().UTC().Add(time.Minute)
	for i := range 4 {
		ev := da.LoginEvent{
			ID: fmt.Sprintf("event-%d", i), AccountID: f.owner.ID, RealmID: id.SystemRealmID,
			OccurredAt: now.Add(time.Duration(i) * time.Second), IP: fmt.Sprintf("192.0.2.%d", i),
			Method: "password", Result: da.LoginOutcomeSuccess,
		}
		if err := f.rt.Store.AppendLoginEvent(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}
	p := operation(t, f, "GET", "/login-events?offset=1&limit=1", nil, 200)
	rows := p["items"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["id"] != "event-2" || p["total"].(float64) < 4 || lookups != 1 {
		t.Fatalf("unfiltered page=%v, geo lookups=%d, want one", p, lookups)
	}
	p = operation(t, f, "GET", "/login-events?q=city-192.0.2.0&limit=1", nil, 200)
	rows = p["items"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["id"] != "event-0" || p["total"] != float64(1) {
		t.Fatalf("geo search must precede pagination: %v", p)
	}
}

func TestOperationsPublicSessionAndClient(t *testing.T) {
	f := newFixture(t, nil)
	rows := operation(t, f, "GET", "/sessions?account_id="+f.owner.ID, nil, 200)["items"].([]any)
	if len(rows) != 1 {
		t.Fatalf("sessions = %d", len(rows))
	}
	row := rows[0].(map[string]any)
	if _, ok := row["binding_key"]; ok || row["account_id"] != f.owner.ID || row["current"] != true {
		t.Fatal("wrong public session projection")
	}
	created := operation(t, f, "POST", "/clients", map[string]any{"name": "Portal", "kind": "web", "redirect_uris": []string{"https://portal.example.test/callback"}}, 201)
	clientID := created["id"].(string)
	if created["client_secret"] == nil {
		t.Fatal("confidential client has no initial credential")
	}
	updated := operation(t, f, "PATCH", "/clients/"+clientID, map[string]any{"name": "Portal renamed"}, 200)
	if _, exists := updated["client_secret"]; exists || updated["name"] != "Portal renamed" {
		t.Fatal("wrong client update projection")
	}
	list := operation(t, f, "GET", "/clients", nil, 200)
	for _, r := range list["items"].([]any) {
		if _, exists := r.(map[string]any)["client_secret"]; exists {
			t.Fatal("client listing returned a credential")
		}
	}
	operation(t, f, "POST", "/clients/"+clientID+"/rotate-secret", nil, 403)
	operation(t, f, "DELETE", "/clients/"+clientID, nil, 204)
}
