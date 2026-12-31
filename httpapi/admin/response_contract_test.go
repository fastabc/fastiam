package admin

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	da "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
)

// Exercise the mounted handler, including the embedded fields omitted from
// storage JSON when an event has no login identifier or operation target.
func TestAdminPageContracts(t *testing.T) {
	type schema struct {
		Ref        string `json:"$ref"`
		Required   []string
		Properties map[string]schema
		Items      *schema
		AllOf      []schema
	}
	var spec struct {
		Components struct{ Schemas map[string]schema }
		Paths      map[string]struct {
			Get struct {
				Responses map[string]struct {
					Content map[string]struct{ Schema schema }
				}
			}
		}
	}
	raw, err := os.ReadFile("../../api/openapi/v1/admin.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, &Config{GeoLookup: func(string) *id.SessionGeo {
		return &id.SessionGeo{City: "Sample City", CountryCode: "XX"}
	}})
	ctx := t.Context()
	now := time.Now().UTC()
	const realm = id.SystemRealmID
	_, err = f.rt.Store.WithPolicyTx(ctx, func(tx store.Store) error {
		account := f.owner
		account.Username = "testowner"
		if err := tx.UpdateAccount(ctx, account); err != nil {
			return err
		}
		if err := tx.AppendAudit(ctx, da.Event{ID: "untargeted", RealmID: realm, IP: "192.0.2.1", OccurredAt: now}); err != nil {
			return err
		}
		if err := tx.AppendLoginEvent(ctx, da.LoginEvent{ID: "anonymous", RealmID: realm, IP: "192.0.2.2", OccurredAt: now}); err != nil {
			return err
		}
		if err := tx.CreateGroup(ctx, id.Group{ID: "grp_contract", RealmID: realm, ScopeID: authz.RootScopeID, Name: "Ops", MemberIDs: []string{account.ID}, CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		return tx.CreateGrant(ctx, authz.ResourceGrant{
			ID: "grant", RealmID: realm, ScopeID: authz.RootScopeID, ResourceID: "doc-1", ResourceType: "doc",
			SubjectType: authz.SubjectTypeAccount, SubjectID: account.ID, Action: "app:doc.read", Effect: authz.EffectAllow, CreatedAt: now,
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, name, field string }{
		{"/groups", "IAMGroup", "member_count"},
		{"/bindings", "IAMBinding", "subject_username"},
		{"/grants", "IAMGrant", "subject_username"},
		{"/sessions", "IAMSession", "username"},
		{"/login-events", "IAMLoginEvent", "geo"},
		{"/audit", "IAMAuditEvent", "geo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parts := spec.Paths["/api/v1"+tc.path].Get.Responses["200"].Content["application/json"].Schema.AllOf
			if len(parts) != 2 || parts[0].Ref != "#/components/schemas/Page" {
				t.Fatal("missing page response schema")
			}
			if items := parts[1].Properties["items"].Items; items == nil || items.Ref != "#/components/schemas/"+tc.name {
				t.Fatal("wrong page item schema")
			}
			s := spec.Components.Schemas[tc.name]
			found := false
			for _, item := range operation(t, f, "GET", tc.path, nil, 200)["items"].([]any) {
				row := item.(map[string]any)
				for _, field := range s.Required {
					if _, ok := row[field]; !ok {
						t.Errorf("missing required field %s", field)
					}
				}
				for field := range row {
					if _, ok := s.Properties[field]; !ok {
						t.Errorf("undocumented field %s", field)
					}
				}
				found = found || row[tc.field] != nil
			}
			if !found {
				t.Errorf("no row contained %s", tc.field)
			}
		})
	}
}

func TestListAuditsEnrichesAccountActorName(t *testing.T) {
	f := newFixture(t, nil)
	ctx := t.Context()
	now := time.Now().UTC()
	const realm = id.SystemRealmID
	_, err := f.rt.Store.WithPolicyTx(ctx, func(tx store.Store) error {
		account := f.owner
		account.Username = "admin"
		account.DisplayName = "System Admin"
		if err := tx.UpdateAccount(ctx, account); err != nil {
			return err
		}
		for _, ev := range []da.Event{
			{ID: "aud_blank", RealmID: realm, ActorID: account.ID, ActorName: "", Action: "iam.auth.logout", OccurredAt: now},
			{ID: "aud_raw_id", RealmID: realm, ActorID: account.ID, ActorName: account.ID, Action: "cert:certificates.preflight", OccurredAt: now.Add(time.Second)},
			{ID: "aud_custom", RealmID: realm, ActorID: account.ID, ActorName: "Historical Name", Action: "mesh:nodes.update", OccurredAt: now.Add(2 * time.Second)},
			{ID: "aud_anon", RealmID: realm, ActorID: "anonymous", ActorName: "anonymous", Action: "mesh:tenants.create", OccurredAt: now.Add(3 * time.Second)},
		} {
			if err := tx.AppendAudit(ctx, ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, item := range operation(t, f, "GET", "/audit", nil, 200)["items"].([]any) {
		row := item.(map[string]any)
		if idStr, ok := row["id"].(string); ok {
			got[idStr], _ = row["actor_name"].(string)
		}
	}
	want := map[string]string{
		"aud_blank":  "System Admin",
		"aud_raw_id": "System Admin",
		"aud_custom": "Historical Name",
		"aud_anon":   "anonymous",
	}
	for idStr, wantName := range want {
		if got[idStr] != wantName {
			t.Errorf("audit %s actor_name = %q, want %q", idStr, got[idStr], wantName)
		}
	}
}

func TestOpenAPIVersionsMatchCandidate(t *testing.T) {
	for _, name := range []string{"admin", "identity", "pdp"} {
		raw, err := os.ReadFile("../../api/openapi/v1/" + name + ".json")
		if err != nil {
			t.Fatalf("%s.json: %v", name, err)
		}
		var doc struct {
			Info struct {
				Version string `json:"version"`
			} `json:"info"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s.json: %v", name, err)
		}
		if doc.Info.Version != "0.4.0" {
			t.Errorf("%s.json info.version = %q, want 0.4.0", name, doc.Info.Version)
		}
	}
}
