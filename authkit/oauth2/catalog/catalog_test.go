package catalog_test

import (
	"strings"
	"testing"

	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/authkit/oauth2/catalog"
)

func TestCatalogCompletenessPurityAndOrdering(t *testing.T) {
	presets := oauth2.BuiltinPresets()
	cat := catalog.PresetCatalog()
	all := catalog.AllProviderDescriptors()

	if len(presets) != 52 || len(cat) != 52 || len(all) != 54 {
		t.Fatalf("unexpected catalog counts: presets=%d catalog=%d all=%d", len(presets), len(cat), len(all))
	}
	if presets[0] != oauth2.PresetGoogle || presets[1] != oauth2.PresetGitHub || presets[2] != oauth2.PresetMicrosoft || presets[3] != oauth2.PresetApple || presets[4] != oauth2.PresetFacebook || presets[5] != oauth2.PresetWeChat || presets[6] != oauth2.PresetX {
		t.Fatalf("unexpected top popularity ordering: %v", presets[:10])
	}
	if all[len(all)-2].Kind != oauth2.PresetOIDC || all[len(all)-1].Kind != oauth2.PresetCustom {
		t.Fatalf("expected generic oidc/custom at end, got %s, %s", all[len(all)-2].Kind, all[len(all)-1].Kind)
	}

	cl := oauth2.NewClient()
	seenKind := make(map[string]struct{}, len(cat))
	prevOrder := 0
	for i, d := range cat {
		if presets[i] != d.Kind {
			t.Fatalf("preset/catalog mismatch at %d: %s vs %s", i, presets[i], d.Kind)
		}
		if _, dup := seenKind[d.Kind]; dup {
			t.Fatalf("duplicate preset kind %q", d.Kind)
		}
		seenKind[d.Kind] = struct{}{}
		if d.Order <= prevOrder {
			t.Fatalf("catalog not strictly ordered at %q: order=%d prev=%d", d.Kind, d.Order, prevOrder)
		}
		prevOrder = d.Order
		if oauth2.CanonicalOrder(d.Kind) != d.Order {
			t.Fatalf("CanonicalOrder(%q)=%d want %d", d.Kind, oauth2.CanonicalOrder(d.Kind), d.Order)
		}
		if d.DisplayName == "" || d.Category == "" || d.Protocol == "" || d.Summary == "" || d.SummaryZH == "" || len(d.SetupSteps) == 0 || len(d.SetupStepsZH) == 0 || d.CallbackPathHint == "" || len(d.Fields) < 2 {
			t.Fatalf("incomplete descriptor for %q: %+v", d.Kind, d)
		}
		for _, f := range d.Fields {
			if f.Key == "redirect_url" || f.Key == "allowed_domains" {
				t.Fatalf("authkit/oauth2/catalog must not leak IAM-layer field %q in %q", f.Key, d.Kind)
			}
		}
		if d.Kind == oauth2.PresetEbay && d.GolangOAuth2Ref != "ebay.Endpoint" {
			t.Fatalf("ebay ref = %q, want ebay.Endpoint", d.GolangOAuth2Ref)
		}
		got, ok := catalog.LookupPresetDescriptor(d.Kind)
		if !ok || got.Kind != d.Kind {
			t.Fatalf("LookupPresetDescriptor(%q) failed", d.Kind)
		}

		cfg := oauth2.ProviderConfig{ID: d.Kind, Kind: d.Kind, ClientID: "cid_" + d.Kind, ClientSecret: "sec_" + d.Kind}
		switch d.Kind {
		case oauth2.PresetAWSCognito:
			cfg.Domain = "https://myapp.auth.us-east-1.amazoncognito.com"
		case oauth2.PresetAzureADB2C:
			cfg.Tenant = "contoso"
			cfg.Policy = "B2C_1_SignUpSignIn"
		case oauth2.PresetAsgardeo:
			cfg.Tenant = "myorg"
		case oauth2.PresetShopify:
			cfg.Host = "my-store.myshopify.com"
		case oauth2.PresetStackOverflow, oauth2.PresetOdnoklassniki:
			cfg.APIKey = "app_key_123"
		}
		p, err := oauth2.NewProvider(cfg)
		if err != nil {
			t.Fatalf("NewProvider(%q) failed: %v", d.Kind, err)
		}
		authURL, err := cl.BuildAuthURL(p, oauth2.AuthURLParams{
			RedirectURI:   "https://app.example.com/auth/oauth/" + d.Kind + "/callback",
			State:         "state_val",
			Nonce:         "nonce_val",
			CodeChallenge: "challenge_val",
		})
		if err != nil || !strings.HasPrefix(authURL, "https://") {
			t.Fatalf("BuildAuthURL(%q) failed: url=%q err=%v", d.Kind, authURL, err)
		}
	}

	cat[0].DisplayName = "Tampered"
	cat[0].DefaultScopes[0] = "evil"
	fresh, ok := catalog.LookupPresetDescriptor(oauth2.PresetGoogle)
	if !ok || fresh.DisplayName != "Google" || fresh.DefaultScopes[0] != "openid" {
		t.Fatalf("catalog clone broken: %+v", fresh)
	}
	if _, ok := catalog.LookupPresetDescriptor("nonexistent"); ok {
		t.Fatal("expected LookupPresetDescriptor miss for unknown kind")
	}
}
