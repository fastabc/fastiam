package admin

import (
	"encoding/json"
	"net/http"
	"testing"

	id "github.com/fastabc/fastiam/domain/identity"
)

func TestAdminTiersAndCapabilities(t *testing.T) {
	t.Run("simple tier routes and guards", func(t *testing.T) {
		f := newFixture(t, &Config{Tier: TierSimple})
		ops := map[string]bool{}
		for _, op := range f.h.Operations() {
			ops[op.ID] = true
		}
		for _, allowed := range []string{"listAccounts", "createAccount", "listRoles", "createBinding", "listInvitations", "listAdminSessions", "listAudits"} {
			if !ops[allowed] {
				t.Errorf("expected %s in simple tier", allowed)
			}
		}
		for _, denied := range []string{"listGroups", "createRole", "updateRole", "deleteRole", "dryRunRole", "listPermissionTree", "listGrants", "listScopes", "listClients", "listIdPs", "getAuthPolicy", "updateAuthPolicy", "explainPolicyDecision", "listRealms"} {
			if ops[denied] {
				t.Errorf("unexpected %s in simple tier", denied)
			}
		}
		if w := f.do("POST", "/roles", `{"name":"Custom","scope_id":"root","rules":{}}`, nil); w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusNotFound {
			t.Fatalf("POST /roles in simple tier = %d, want 404/405", w.Code)
		}
		if w := f.do("GET", "/groups", "", nil); w.Code != http.StatusNotFound {
			t.Fatalf("GET /groups in simple tier = %d, want 404", w.Code)
		}
		capsW := f.do("GET", "/capabilities", "", nil)
		if capsW.Code != http.StatusOK {
			t.Fatalf("GET /capabilities = %d: %s", capsW.Code, capsW.Body.String())
		}
		var caps CapabilitiesResponse
		if err := json.Unmarshal(capsW.Body.Bytes(), &caps); err != nil {
			t.Fatal(err)
		}
		if caps.Tier != TierSimple || caps.Features["roles_write"] || caps.Features["groups"] || caps.Features["conditions"] || caps.Features["realms"] || !caps.Features["invitations"] {
			t.Fatalf("unexpected simple capabilities: %+v", caps)
		}
	})

	t.Run("standard tier", func(t *testing.T) {
		f := newFixture(t, &Config{Tier: TierStandard})
		var caps CapabilitiesResponse
		w := f.do("GET", "/capabilities", "", nil)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &caps) != nil {
			t.Fatalf("standard caps failed: %d %s", w.Code, w.Body.String())
		}
		if caps.Tier != TierStandard || !caps.Features["groups"] || !caps.Features["roles_write"] || !caps.Features["idps"] || !caps.Features["auth_policy"] ||
			caps.Features["grants"] || caps.Features["conditions"] || caps.Features["scopes"] || caps.Features["simulator"] || caps.Features["clients"] {
			t.Fatalf("unexpected standard caps: %+v", caps)
		}
		// Conditions rejected fail-closed even when roles_write is enabled.
		w = f.do("POST", "/roles", `{"name":"CondRole","scope_id":"root","rules":{"iam:accounts.read":"ALLOW"},"condition":"eq(1,1)"}`, nil)
		requireOperationCode(t, w, http.StatusForbidden, "ERR_FORBIDDEN")
	})

	t.Run("scoped host override (FastMesh style)", func(t *testing.T) {
		off := false
		f := newFixture(t, &Config{Tier: TierScoped, Features: FeatureFlags{AllowScopesWrite: &off, AllowAuthPolicyWrite: &off}})
		if w := f.do("GET", "/auth-policy", "", nil); w.Code != 200 {
			t.Fatalf("GET /auth-policy = %d", w.Code)
		}
		if w := f.do("PUT", "/auth-policy", `{}`, nil); w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("PUT /auth-policy with AllowAuthPolicyWrite=false = %d, want 405", w.Code)
		}
		if w := f.do("POST", "/scopes", `{}`, nil); w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST /scopes with AllowScopesWrite=false = %d, want 405", w.Code)
		}
		var caps CapabilitiesResponse
		w := f.do("GET", "/capabilities", "", nil)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &caps) != nil {
			t.Fatalf("caps failed: %d", w.Code)
		}
		if !caps.Features["scopes"] || caps.Features["scopes_write"] || !caps.Features["auth_policy"] || caps.Features["auth_policy_write"] || !caps.Features["conditions"] {
			t.Fatalf("unexpected scoped-host caps: %+v", caps)
		}
	})

	t.Run("enterprise tier requires multi_realm", func(t *testing.T) {
		f := newFixture(t, &Config{Tier: TierEnterprise})
		var caps CapabilitiesResponse
		w := f.do("GET", "/capabilities", "", nil)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &caps) != nil {
			t.Fatalf("enterprise caps failed: %d %s", w.Code, w.Body.String())
		}
		if caps.Tier != TierEnterprise || caps.Mode != ModeMultiRealm || !caps.Features["realms"] {
			t.Fatalf("unexpected enterprise caps: %+v", caps)
		}
		if _, err := NewHandler(Config{Runtime: f.rt, Tier: TierEnterprise, Mode: ModeSingleRealm}); err == nil {
			t.Fatal("expected enterprise+single_realm error")
		}
		if _, err := NewHandler(Config{Runtime: f.rt, Tier: Tier("invalid")}); err == nil {
			t.Fatal("expected unknown tier error")
		}
	})

	t.Run("capabilities auth boundaries", func(t *testing.T) {
		f := newFixture(t, &Config{Tier: TierSimple})
		if w := f.do("GET", "/capabilities", "", map[string]string{"Authorization": ""}); w.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated /capabilities = %d, want 401", w.Code)
		}
		ctx := t.Context()
		acct := operation(t, f, "POST", "/accounts", map[string]any{"email": "noperm@caps.test", "display_name": "NoPerm"}, 201)
		if err := f.rt.Identity.SetPassword(ctx, id.SystemRealmID, acct["id"].(string), fixturePassword); err != nil {
			t.Fatal(err)
		}
		sess, err := f.rt.Identity.Login(ctx, id.LoginInput{RealmID: id.SystemRealmID, Identifier: "noperm@caps.test", Password: fixturePassword, HTTPS: true})
		if err != nil {
			t.Fatal(err)
		}
		limited := *f
		limited.token = sess.Token
		requireOperationCode(t, limited.do("GET", "/capabilities", "", nil), http.StatusForbidden, "ERR_FORBIDDEN")
	})

	t.Run("disabled auth_policy_write blocks realm policy edits", func(t *testing.T) {
		off := false
		f := newFixture(t, &Config{Tier: TierEnterprise, Features: FeatureFlags{AllowAuthPolicyWrite: &off}})
		requireOperationCode(t, f.do("PATCH", "/realms/system", `{"auth_policy":{"self_register_enabled":true}}`, nil), http.StatusForbidden, "ERR_FORBIDDEN")
		requireOperationCode(t, f.do("PATCH", "/realms/system", `{"session_policy":{"idle_timeout_seconds":600}}`, nil), http.StatusForbidden, "ERR_FORBIDDEN")
		requireOperationCode(t, f.do("POST", "/realms", `{"id":"biz2","name":"Biz2","boundary":["app:read"],"auth_policy":{"self_register_enabled":true}}`, nil), http.StatusForbidden, "ERR_FORBIDDEN")
		if w := f.do("PATCH", "/realms/system", `{"description":"ok desc"}`, nil); w.Code != http.StatusOK {
			t.Fatalf("description-only PATCH /realms/system = %d: %s", w.Code, w.Body.String())
		}
	})
}

func TestAdminExposeSelfPermissions(t *testing.T) {
	t.Run("disabled by default returns 404", func(t *testing.T) {
		f := newFixture(t, &Config{Tier: TierSimple})
		if w := f.do("GET", "/self-permissions", "", nil); w.Code != http.StatusNotFound {
			t.Fatalf("GET /self-permissions = %d, want 404", w.Code)
		}
	})

	t.Run("enabled on simple and scoped tiers", func(t *testing.T) {
		for _, tier := range []Tier{TierSimple, TierScoped} {
			t.Run(string(tier), func(t *testing.T) {
				f := newFixture(t, &Config{Tier: tier, ExposeSelfPermissions: true})
				for _, op := range f.h.Operations() {
					if op.Path == "/self-permissions" {
						t.Fatalf("Operations() must exclude /self-permissions: %+v", op)
					}
				}
				if w := f.do("GET", "/self-permissions", "", map[string]string{"Authorization": ""}); w.Code != http.StatusUnauthorized {
					t.Fatalf("unauthenticated /self-permissions = %d, want 401", w.Code)
				}
				w := f.do("GET", "/self-permissions", "", nil)
				if w.Code != http.StatusOK {
					t.Fatalf("owner /self-permissions = %d: %s", w.Code, w.Body.String())
				}
				var ownerResp struct {
					Permissions []string `json:"permissions"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &ownerResp); err != nil {
					t.Fatal(err)
				}
				if len(ownerResp.Permissions) == 0 {
					t.Fatal("expected non-empty owner permissions")
				}

				ctx := t.Context()
				acct := operation(t, f, "POST", "/accounts", map[string]any{"email": "noperm@selfperm.test", "display_name": "NoPerm"}, 201)
				if err := f.rt.Identity.SetPassword(ctx, id.SystemRealmID, acct["id"].(string), fixturePassword); err != nil {
					t.Fatal(err)
				}
				sess, err := f.rt.Identity.Login(ctx, id.LoginInput{RealmID: id.SystemRealmID, Identifier: "noperm@selfperm.test", Password: fixturePassword, HTTPS: true})
				if err != nil {
					t.Fatal(err)
				}
				limited := *f
				limited.token = sess.Token
				lw := limited.do("GET", "/self-permissions", "", nil)
				if lw.Code != http.StatusOK {
					t.Fatalf("limited /self-permissions = %d: %s", lw.Code, lw.Body.String())
				}
				var limitedResp struct {
					Permissions []string `json:"permissions"`
				}
				if err := json.Unmarshal(lw.Body.Bytes(), &limitedResp); err != nil {
					t.Fatal(err)
				}
				if limitedResp.Permissions == nil || len(limitedResp.Permissions) != 0 {
					t.Fatalf("limited permissions = %#v, want empty non-nil slice", limitedResp.Permissions)
				}
			})
		}
	})

	t.Run("rejected on enterprise multi_realm mode", func(t *testing.T) {
		f := newFixture(t, &Config{Tier: TierSimple})
		if _, err := NewHandler(Config{Runtime: f.rt, Tier: TierEnterprise, ExposeSelfPermissions: true}); err == nil {
			t.Fatal("expected ExposeSelfPermissions on enterprise multi_realm to fail")
		}
	})
}
