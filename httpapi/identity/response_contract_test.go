package identity_test

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
)

// The handler writes these structs directly; changes to their public JSON
// fields must also update the checked-in schema used by host/Studio clients.
func TestIdentityResponseSchemasMatchWireFields(t *testing.T) {
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Required   []string
				Properties map[string]json.RawMessage
			}
		}
	}
	raw, err := os.ReadFile("../../api/openapi/v1/identity.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{
		"Account": identity.Account{}, "Session": identity.Session{}, "SessionGeo": identity.SessionGeo{},
		"StepUpResponse": iam.StepUpResult{}, "MFAEnrollResponse": iam.TOTPSetupResult{},
		"MFAConfirmResponse": iam.TOTPEnableResult{},
	} {
		t.Run(name, func(t *testing.T) {
			schema, ok := doc.Components.Schemas[name]
			if !ok {
				t.Fatalf("missing schema %s", name)
			}
			props := map[string]bool{}
			typ := reflect.TypeOf(value)
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				key, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
				if key == "-" || !f.IsExported() {
					continue
				}
				if key == "" {
					key = f.Name
				}
				props[key] = true
				if _, ok := schema.Properties[key]; !ok {
					t.Errorf("undocumented field %q", key)
				}
				if required := slices.Contains(schema.Required, key); required == slices.Contains(strings.Split(opts, ","), "omitempty") {
					t.Errorf("field %q completeness: required=%v tag=%q", key, required, f.Tag.Get("json"))
				}
			}
			for k := range schema.Properties {
				if !props[k] {
					t.Errorf("documented field %q is not serialized", k)
				}
			}
		})
	}
}

func TestSelfSessionProjection(t *testing.T) {
	f := newSelfFixture(t)
	f.cfg.CookieOnly = true
	f.cfg.GeoLookup = func(string) *identity.SessionGeo { return &identity.SessionGeo{City: "Sample City"} }
	h := f.handler()
	login := f.call(h, "POST", selfOrigin+"/auth/login", "", selfLogin, nil, "", 200)
	cookie := selfCookie(t, login)
	res := f.call(h, "GET", selfOrigin+"/auth/sessions", "", "", cookie, "", 200)
	var page struct {
		Items []struct {
			Current bool
			Geo     *identity.SessionGeo
		}
	}
	if err := json.Unmarshal(res.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || !page.Items[0].Current || page.Items[0].Geo == nil || page.Items[0].Geo.City != "Sample City" {
		t.Fatal("missing current session or location")
	}
}

// The host-mounted admin handler, not the identity handler, owns these schemas.
// Pin the names a plugin may send to values the embedded engine recognizes.
func TestAdminBFFPolicyVocabulary(t *testing.T) {
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Enum []string
				}
			}
		}
	}
	raw, err := os.ReadFile("../../api/openapi/v1/admin.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		schema, field string
		want          []string
	}{
		{"IAMBinding", "subject_type", []string{string(authz.SubjectTypeAccount), string(authz.SubjectTypeGroup)}},
		{"IAMGrant", "subject_type", []string{string(authz.SubjectTypeAccount), string(authz.SubjectTypeGroup)}},
		{"IAMGrant", "effect", []string{string(authz.EffectAllow), string(authz.EffectDeny)}},
	} {
		got := slices.Clone(doc.Components.Schemas[tc.schema].Properties[tc.field].Enum)
		slices.Sort(got)
		slices.Sort(tc.want)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s.%s enum=%v, want %v", tc.schema, tc.field, got, tc.want)
		}
	}
}

func TestPatchMeReturnsTOTPEnabledAndRejectsUnknownJSONField(t *testing.T) {
	f := newSelfFixture(t)
	f.cfg.CookieOnly = true
	f.cfg.EnableProfileWrite = true
	h := f.handler()
	login := f.call(h, "POST", selfOrigin+"/auth/login", "", selfLogin, nil, "", 200)
	cookie := selfCookie(t, login)

	res := f.call(h, "PATCH", selfOrigin+"/auth/me", selfOrigin, `{"display_name":"Updated User"}`, cookie, "", 200)
	var body map[string]any
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	v, has := body["totp_enabled"]
	if !has {
		t.Fatalf("PATCH /auth/me missing totp_enabled: %s", res.Body.String())
	}
	if b, ok := v.(bool); !ok || b {
		t.Fatalf("PATCH /auth/me totp_enabled = %#v, want false", v)
	}
	f.call(h, "PATCH", selfOrigin+"/auth/me", selfOrigin, `{"display_name":"X","unknown_field":1}`, cookie, "", 400)
}
