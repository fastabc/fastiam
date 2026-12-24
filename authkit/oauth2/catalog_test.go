package oauth2

import (
	"context"
	"crypto"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCatalogCompletenessOrderingAndMinimalCreation(t *testing.T) {
	presets := BuiltinPresets()
	catalog := PresetCatalog()
	all := AllProviderDescriptors()

	if len(presets) != 52 || len(catalog) != 52 || len(all) != 54 {
		t.Fatalf("unexpected catalog counts: presets=%d catalog=%d all=%d", len(presets), len(catalog), len(all))
	}
	if presets[0] != PresetGoogle || presets[1] != PresetGitHub || presets[2] != PresetMicrosoft || presets[3] != PresetApple || presets[4] != PresetFacebook || presets[5] != PresetWeChat || presets[6] != PresetX {
		t.Fatalf("unexpected top popularity ordering: %v", presets[:10])
	}
	if all[len(all)-2].Kind != PresetOIDC || all[len(all)-1].Kind != PresetCustom {
		t.Fatalf("expected generic oidc/custom at end, got %s, %s", all[len(all)-2].Kind, all[len(all)-1].Kind)
	}

	cl := NewClient()
	seenKind := make(map[string]struct{}, len(catalog))
	prevOrder := 0
	for i, d := range catalog {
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
		if CanonicalOrder(d.Kind) != d.Order {
			t.Fatalf("CanonicalOrder(%q)=%d want %d", d.Kind, CanonicalOrder(d.Kind), d.Order)
		}
		if d.DisplayName == "" || d.Category == "" || d.Protocol == "" || d.Summary == "" || d.SummaryZH == "" || len(d.SetupSteps) == 0 || len(d.SetupStepsZH) == 0 || d.CallbackPathHint == "" || len(d.Fields) < 2 {
			t.Fatalf("incomplete descriptor for %q: %+v", d.Kind, d)
		}
		if d.Fields[0].Key != "client_id" || !d.Fields[0].Required || !strings.HasPrefix(d.Fields[0].EnvKey, "FASTIAM_OAUTH_") {
			t.Fatalf("bad primary field for %q: %+v", d.Kind, d.Fields[0])
		}
		got, ok := LookupPresetDescriptor(d.Kind)
		if !ok || got.Kind != d.Kind {
			t.Fatalf("LookupPresetDescriptor(%q) failed", d.Kind)
		}

		// Ensure every built-in preset constructs cleanly with minimal required parameters and builds a valid auth URL.
		cfg := ProviderConfig{ID: d.Kind, Kind: d.Kind, ClientID: "cid_" + d.Kind, ClientSecret: "sec_" + d.Kind}
		switch d.Kind {
		case PresetAWSCognito:
			cfg.Domain = "https://myapp.auth.us-east-1.amazoncognito.com"
		case PresetAzureADB2C:
			cfg.Tenant = "contoso"
			cfg.Policy = "B2C_1_SignUpSignIn"
		case PresetAsgardeo:
			cfg.Tenant = "myorg"
		case PresetShopify:
			cfg.Host = "my-store.myshopify.com"
		case PresetStackOverflow, PresetOdnoklassniki:
			cfg.APIKey = "app_key_123"
		}
		p, err := NewProvider(cfg)
		if err != nil {
			t.Fatalf("NewProvider(%q) failed: %v", d.Kind, err)
		}
		authURL, err := cl.BuildAuthURL(p, AuthURLParams{
			RedirectURI:   "https://app.example.com/auth/oauth/" + d.Kind + "/callback",
			State:         "state_val",
			Nonce:         "nonce_val",
			CodeChallenge: "challenge_val",
		})
		if err != nil || !strings.HasPrefix(authURL, "https://") {
			t.Fatalf("BuildAuthURL(%q) failed: url=%q err=%v", d.Kind, authURL, err)
		}
	}

	// Mutating returned catalog must not affect internal single-source-of-truth state.
	catalog[0].DisplayName = "Tampered"
	catalog[0].DefaultScopes[0] = "evil"
	fresh, ok := LookupPresetDescriptor(PresetGoogle)
	if !ok || fresh.DisplayName != "Google" || fresh.DefaultScopes[0] != "openid" {
		t.Fatalf("catalog clone broken: %+v", fresh)
	}
	if _, ok := LookupPresetDescriptor("nonexistent"); ok {
		t.Fatal("expected LookupPresetDescriptor miss for unknown kind")
	}
}

func TestParameterizedPresetsValidationAndDerivation(t *testing.T) {
	// AWS Cognito
	cog, err := NewProvider(ProviderConfig{ID: "cognito", Kind: PresetAWSCognito, ClientID: "c", Domain: "https://demo.auth.us-west-2.amazoncognito.com/"})
	if err != nil || cog.AuthURL() != "https://demo.auth.us-west-2.amazoncognito.com/oauth2/authorize" ||
		cog.TokenURL() != "https://demo.auth.us-west-2.amazoncognito.com/oauth2/token" ||
		cog.UserInfoURL() != "https://demo.auth.us-west-2.amazoncognito.com/oauth2/userInfo" {
		t.Fatalf("aws_cognito derived endpoints mismatch: %+v err=%v", cog, err)
	}
	// Azure AD B2C
	b2c, err := NewProvider(ProviderConfig{ID: "b2c", Kind: PresetAzureADB2C, ClientID: "c", Tenant: "contoso", Policy: "B2C_1_SignUpSignIn"})
	if err != nil || b2c.AuthURL() != "https://contoso.b2clogin.com/contoso.onmicrosoft.com/B2C_1_SignUpSignIn/oauth2/v2.0/authorize" ||
		b2c.TokenURL() != "https://contoso.b2clogin.com/contoso.onmicrosoft.com/B2C_1_SignUpSignIn/oauth2/v2.0/token" ||
		b2c.JWKSURL() != "https://contoso.b2clogin.com/contoso.onmicrosoft.com/B2C_1_SignUpSignIn/discovery/v2.0/keys" {
		t.Fatalf("azure_ad_b2c derived endpoints mismatch: %+v err=%v", b2c, err)
	}
	// Asgardeo
	asg, err := NewProvider(ProviderConfig{ID: "asg", Kind: PresetAsgardeo, ClientID: "c", Tenant: "acme"})
	if err != nil || asg.AuthURL() != "https://api.asgardeo.io/t/acme/oauth2/authorize" ||
		asg.TokenURL() != "https://api.asgardeo.io/t/acme/oauth2/token" ||
		asg.UserInfoURL() != "https://api.asgardeo.io/t/acme/oauth2/userinfo" {
		t.Fatalf("asgardeo derived endpoints mismatch: %+v err=%v", asg, err)
	}
	// Shopify
	shop, err := NewProvider(ProviderConfig{ID: "shop", Kind: PresetShopify, ClientID: "c", Host: "acme-shop.myshopify.com"})
	if err != nil || shop.AuthURL() != "https://acme-shop.myshopify.com/admin/oauth/authorize" ||
		shop.TokenURL() != "https://acme-shop.myshopify.com/admin/oauth/access_token" ||
		shop.UserInfoURL() != "https://acme-shop.myshopify.com/admin/api/2025-01/shop.json" {
		t.Fatalf("shopify derived endpoints mismatch: %+v err=%v", shop, err)
	}
	// Self-hosted GitLab
	gl, err := NewProvider(ProviderConfig{ID: "gl-corp", Kind: PresetGitLab, ClientID: "c", Domain: "https://git.corp.example/"})
	if err != nil || gl.AuthURL() != "https://git.corp.example/oauth/authorize" || gl.UserInfoURL() != "https://git.corp.example/oauth/userinfo" {
		t.Fatalf("self-hosted gitlab derived endpoints mismatch: %+v err=%v", gl, err)
	}

	// Negative parameterized validations
	for _, bad := range []ProviderConfig{
		{ID: "cog1", Kind: PresetAWSCognito, ClientID: "c"},
		{ID: "cog2", Kind: PresetAWSCognito, ClientID: "c", Domain: "http://evil.example.com"},
		{ID: "cog3", Kind: PresetAWSCognito, ClientID: "c", Domain: "https://169.254.169.254"},
		{ID: "b2c1", Kind: PresetAzureADB2C, ClientID: "c", Tenant: "contoso"},
		{ID: "b2c2", Kind: PresetAzureADB2C, ClientID: "c", Tenant: "../evil", Policy: "B2C_1_SignIn"},
		{ID: "b2c3", Kind: PresetAzureADB2C, ClientID: "c", Tenant: "contoso", Policy: "bad/policy"},
		{ID: "asg1", Kind: PresetAsgardeo, ClientID: "c"},
		{ID: "asg2", Kind: PresetAsgardeo, ClientID: "c", Tenant: "bad..tenant"},
		{ID: "shop1", Kind: PresetShopify, ClientID: "c"},
		{ID: "shop2", Kind: PresetShopify, ClientID: "c", Host: "https://bad.myshopify.com"},
		{ID: "shop3", Kind: PresetShopify, ClientID: "c", Host: "169.254.169.254"},
		{ID: "shop4", Kind: PresetShopify, ClientID: "c", Host: "evil..com"},
	} {
		if _, err := NewProvider(bad); !errors.Is(err, ErrInvalidProviderConfig) {
			t.Errorf("expected ErrInvalidProviderConfig for %+v, got %v", bad, err)
		}
	}
}

func TestExpandedProvidersProtocolAndProfileParsing(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_760_000_000, 0).UTC()
	pkce, _ := GeneratePKCE()

	// RSA key for Azure AD B2C id_token verification.
	b2cKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b2cIssuer := "https://contoso.b2clogin.com/11111111-2222-3333-4444-555555555555/v2.0/"
	signB2C := func(claims map[string]any) string {
		hb, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "b2c-k1"})
		cb, _ := json.Marshal(claims)
		in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		d := sha256.Sum256([]byte(in))
		sig, err := rsa.SignPKCS1v15(rand.Reader, b2cKey, crypto.SHA256, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return in + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	b2cJWT := signB2C(map[string]any{
		"iss":    b2cIssuer,
		"aud":    "b2c_cid",
		"exp":    now.Add(10 * time.Minute).Unix(),
		"sub":    "b2c_sub_1",
		"nonce":  "b2c_nonce",
		"name":   "B2C User",
		"emails": []string{"b2c@contoso.test"},
	})
	b2cJWKS, _ := json.Marshal(map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": "b2c-k1", "use": "sig", "alg": "RS256", "e": "AQAB",
		"n": base64.RawURLEncoding.EncodeToString(b2cKey.PublicKey.N.Bytes()),
	}}})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/basic/token":
			u, p, ok := r.BasicAuth()
			if !ok || u == "" || p == "" {
				http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
				return
			}
			_ = r.ParseForm()
			if r.FormValue("client_secret") != "" {
				http.Error(w, `{"error":"duplicate_credentials"}`, http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"basic_tok","token_type":"Bearer"}`))
		case "/public/token":
			if _, _, ok := r.BasicAuth(); ok {
				http.Error(w, `{"error":"unexpected_basic"}`, http.StatusBadRequest)
				return
			}
			_ = r.ParseForm()
			if r.FormValue("client_id") != "x_pub" || !VerifyPKCE(r.FormValue("code_verifier"), pkce.Challenge) {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"pub_tok"}`))
		case "/post/token":
			_, _ = w.Write([]byte(`{"access_token":"std_tok","token_type":"Bearer"}`))
		case "/b2c/token":
			_, _ = w.Write([]byte(`{"id_token":"` + b2cJWT + `"}`))
		case "/b2c/jwks":
			_, _ = w.Write(b2cJWKS)
		case "/withings/token":
			_ = r.ParseForm()
			if r.FormValue("action") != "requesttoken" {
				http.Error(w, `{"status":503}`, http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"status":0,"body":{"userid":778899,"access_token":"w_tok"}}`))
		case "/vk/token":
			_, _ = w.Write([]byte(`{"access_token":"vk_tok","user_id":4242,"email":"vk@example.ru"}`))
		case "/shopify/online-token":
			_, _ = w.Write([]byte(`{"access_token":"sh_tok","associated_user":{"id":555,"first_name":"Shop","last_name":"Admin","email":"owner@shop.test","email_verified":true}}`))
		case "/shopify/shop":
			if r.Header.Get("X-Shopify-Access-Token") != "std_tok" {
				http.Error(w, "unauth", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"shop":{"id":888,"name":"Demo Store","email":"store@shop.test"}}`))
		case "/x/me":
			_, _ = w.Write([]byte(`{"data":{"id":"x_101","name":"X Dev","username":"xdev","confirmed_email":"xdev@example.com","profile_image_url":"https://pbs.twimg.com/a.jpg"}}`))
		case "/dropbox/me":
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			b, _ := io.ReadAll(r.Body)
			if strings.TrimSpace(string(b)) != "null" {
				http.Error(w, "body", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"account_id":"dbid:AAA","name":{"display_name":"Dropbox User"},"email":"db@example.com","email_verified":true,"profile_photo_url":"https://db.example/p.png"}`))
		case "/heroku/account":
			if r.Header.Get("Accept") != "application/vnd.heroku+json; version=3" {
				http.Error(w, "accept", http.StatusNotAcceptable)
				return
			}
			_, _ = w.Write([]byte(`{"id":"hk_1","name":"Heroku User","email":"hk@example.com","verified":true}`))
		case "/yandex/info":
			if r.Header.Get("Authorization") != "OAuth std_tok" {
				http.Error(w, "auth", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"id":"ya_1","display_name":"Yandex User","default_email":"ya@yandex.ru","default_avatar_id":"12345/abc"}`))
		case "/bitbucket/user":
			_, _ = w.Write([]byte(`{"uuid":"{bb-1}","display_name":"Bit User","links":{"avatar":{"href":"https://bb.example/a.png"}}}`))
		case "/bitbucket/emails":
			_, _ = w.Write([]byte(`{"values":[{"email":"unconf@bb.test","is_primary":true,"is_confirmed":false},{"email":"conf@bb.test","is_primary":false,"is_confirmed":true}]}`))
		case "/discord/me":
			_, _ = w.Write([]byte(`{"id":"998877","username":"dcuser","global_name":"Discord Dev","email":"dc@example.com","verified":true,"avatar":"avhash123"}`))
		case "/kakao/me":
			_, _ = w.Write([]byte(`{"id":334455,"kakao_account":{"email":"kk@kakao.test","is_email_verified":true,"is_email_valid":true,"profile":{"nickname":"Kakao Nick","profile_image_url":"https://k.example/p.jpg"}}}`))
		case "/naver/me":
			_, _ = w.Write([]byte(`{"resultcode":"00","response":{"id":"nv_1","name":"Naver User","email":"nv@naver.test","profile_image":"https://n.example/p.jpg"}}`))
		case "/so/me":
			if r.URL.Query().Get("access_token") != "std_tok" || r.URL.Query().Get("key") != "so_app_key" || r.URL.Query().Get("site") != "stackoverflow" {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"account_id":12345,"display_name":"SO Dev","profile_image":"https://so.example/p.png"}]}`))
		case "/ok/fb.do":
			q := r.URL.Query()
			secSum := md5.Sum([]byte("std_tok" + "ok_sec"))
			wantSig := md5.Sum([]byte("application_key=ok_pub_keyformat=jsonmethod=users.getCurrentUser" + hex.EncodeToString(secSum[:])))
			if q.Get("sig") != hex.EncodeToString(wantSig[:]) || q.Get("access_token") != "std_tok" {
				http.Error(w, `{"error_code":104}`, http.StatusOK)
				return
			}
			_, _ = w.Write([]byte(`{"uid":"ok_777","name":"OK User","email":"ok@ok.ru","pic_2":"https://ok.example/p.jpg"}`))
		case "/vk/users.get":
			_, _ = w.Write([]byte(`{"response":[{"id":4242,"first_name":"Ivan","last_name":"Petrov","photo_200":"https://vk.example/p.jpg"}]}`))
		case "/mailru/userinfo":
			if r.URL.Query().Get("access_token") != "basic_tok" {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"id":"mr_1","name":"MailRu User","email":"mr@mail.ru","image":"https://mr.example/p.jpg"}`))
		case "/foursquare/self":
			if r.URL.Query().Get("oauth_token") != "std_tok" || r.URL.Query().Get("v") == "" {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"response":{"user":{"id":"fsq_1","firstName":"Jane","lastName":"Doe","contact":{"email":"jane@fsq.test"},"photo":{"prefix":"https://img.fsq/","suffix":".jpg"}}}}`))
		case "/zoom/me":
			_, _ = w.Write([]byte(`{"id":"zm_1","first_name":"Zoom","last_name":"Admin","email":"zm@example.com","verified":1,"pic_url":"https://zm.example/p.jpg"}`))
		case "/paypal/userinfo":
			_, _ = w.Write([]byte(`{"user_id":"pp_1","name":"PayPal Buyer","emails":[{"value":"buyer@paypal.test","primary":true,"confirmed":true}]}`))
		case "/patreon/identity":
			_, _ = w.Write([]byte(`{"data":{"id":"pat_1","attributes":{"full_name":"Creator","email":"cr@patreon.test","is_email_verified":true,"image_url":"https://pat.example/p.jpg"}}}`))
		case "/fitbit/profile":
			_, _ = w.Write([]byte(`{"user":{"encodedId":"FB123","fullName":"Fit User","avatar150":"https://fb.example/a.jpg"}}`))
		case "/badgr/self":
			_, _ = w.Write([]byte(`{"result":[{"entityId":"bg_1","firstName":"Badge","lastName":"Holder","emails":[{"email":"bh@badgr.test","primary":true,"verified":true}]}]}`))
		case "/ebay/user":
			_, _ = w.Write([]byte(`{"userId":"eb_1","username":"ebayer","individualAccount":{"email":"eb@ebay.test"}}`))
		case "/osm/user":
			_, _ = w.Write([]byte(`{"user":{"id":6543,"display_name":"Mapper","img":{"href":"https://osm.example/p.png"}}}`))
		case "/splitwise/user":
			_, _ = w.Write([]byte(`{"user":{"id":321,"first_name":"Split","last_name":"User","email":"sp@sw.test","picture":{"medium":"https://sw.example/p.png"}}}`))
		case "/mailchimp/meta":
			_, _ = w.Write([]byte(`{"user_id":99,"accountname":"mc_org","login":{"login_name":"MC Admin","email":"mc@mailchimp.test"}}`))
		case "/strava/athlete":
			_, _ = w.Write([]byte(`{"id":707,"firstname":"Run","lastname":"Fast","profile":"https://strava.example/p.jpg"}`))
		case "/asana/me":
			_, _ = w.Write([]byte(`{"data":{"gid":"as_1","name":"Asana User","email":"as@asana.test","photo":{"image_128x128":"https://as.example/p.png"}}}`))
		case "/coinbase/user":
			_, _ = w.Write([]byte(`{"data":{"id":"cb_1","name":"CB User","email":"cb@coinbase.test","avatar_url":"https://cb.example/p.png"}}`))
		case "/pipedrive/me":
			_, _ = w.Write([]byte(`{"data":{"id":505,"name":"Pipe User","email":"pd@pipedrive.test","icon_url":"https://pd.example/p.png"}}`))
		case "/spotify/me":
			_, _ = w.Write([]byte(`{"id":"sp_1","display_name":"DJ","email":"dj@spotify.test","images":[{"url":"https://sp.example/p.jpg"}]}`))
		case "/battlenet/userinfo":
			_, _ = w.Write([]byte(`{"sub":"bn_1","battletag":"Hero#1234"}`))
		case "/oidc/userinfo":
			_, _ = w.Write([]byte(`{"sub":"sub_1","name":"OIDC User","email":"oidc@example.test","email_verified":true,"picture":"https://oidc.example/p.png"}`))
		case "/line/profile":
			_, _ = w.Write([]byte(`{"userId":"U12345","displayName":"Line User","pictureUrl":"https://line.example/p.png"}`))
		case "/amazon/profile":
			_, _ = w.Write([]byte(`{"user_id":"amzn1.account.1","name":"Amazon User","email":"amz@example.com"}`))
		case "/instagram/me":
			_, _ = w.Write([]byte(`{"user_id":"ig_1","username":"iguser","profile_picture_url":"https://ig.example/p.jpg"}`))
		case "/pinterest/me":
			_, _ = w.Write([]byte(`{"id":"pin_1","username":"pinner","profile_image":"https://pin.example/p.jpg"}`))
		case "/uber/me":
			_, _ = w.Write([]byte(`{"uuid":"ub_1","first_name":"Uber","last_name":"Rider","email":"ub@uber.test","email_verified":true,"picture":"https://ub.example/p.jpg"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cl := NewClient(WithNow(func() time.Time { return now }))
	redir := "http://127.0.0.1:8080/cb"

	// 1. X confidential (Basic Auth + PKCE) and public client (form client_id + PKCE).
	xConf, err := NewProvider(ProviderConfig{ID: "x", Kind: PresetX, ClientID: "x_cid", ClientSecret: "x_sec", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/x/me"})
	if err != nil {
		t.Fatal(err)
	}
	if prof, _, err := cl.ExchangeAndFetchUserInfo(ctx, xConf, ExchangeParams{Code: "c", RedirectURI: redir, CodeVerifier: pkce.Verifier}, FetchProfileOptions{}); err != nil || prof.Subject != "x_101" || prof.DisplayName != "X Dev" || prof.Email != "xdev@example.com" || !prof.EmailVerified {
		t.Fatalf("x confidential: %+v err=%v", prof, err)
	}
	xPub, err := NewProvider(ProviderConfig{ID: "x-pub", Kind: PresetX, ClientID: "x_pub", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/public/token", UserInfoURL: srv.URL + "/x/me"})
	if err != nil {
		t.Fatal(err)
	}
	if prof, _, err := cl.ExchangeAndFetchUserInfo(ctx, xPub, ExchangeParams{Code: "c", RedirectURI: redir, CodeVerifier: pkce.Verifier}, FetchProfileOptions{}); err != nil || prof.Subject != "x_101" {
		t.Fatalf("x public: %+v err=%v", prof, err)
	}

	// 2. Azure AD B2C (signed id_token + JWKS, emails array claim).
	b2cProv, err := NewProvider(ProviderConfig{
		ID: "b2c", Kind: PresetAzureADB2C, ClientID: "b2c_cid", ClientSecret: "b2c_sec",
		Tenant: "contoso", Policy: "B2C_1_SignUpSignIn",
		Issuer: b2cIssuer, AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/b2c/token", JWKSURL: srv.URL + "/b2c/jwks",
	})
	if err != nil {
		t.Fatal(err)
	}
	if prof, _, err := cl.ExchangeAndFetchUserInfo(ctx, b2cProv, ExchangeParams{Code: "c", RedirectURI: redir}, FetchProfileOptions{Nonce: "b2c_nonce"}); err != nil || prof.Subject != "b2c_sub_1" || prof.Email != "b2c@contoso.test" || prof.DisplayName != "B2C User" {
		t.Fatalf("azure_ad_b2c: %+v err=%v", prof, err)
	}

	// 3. Withings (action=requesttoken + token body userid).
	withProv, err := NewProvider(ProviderConfig{ID: "withings", Kind: PresetWithings, ClientID: "w_cid", ClientSecret: "w_sec", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/withings/token"})
	if err != nil {
		t.Fatal(err)
	}
	if prof, _, err := cl.ExchangeAndFetchUserInfo(ctx, withProv, ExchangeParams{Code: "c", RedirectURI: redir}, FetchProfileOptions{}); err != nil || prof.Subject != "778899" {
		t.Fatalf("withings: %+v err=%v", prof, err)
	}

	// 4. Shopify (both online associated_user and shop.json fallback).
	shopOnline, err := NewProvider(ProviderConfig{ID: "shopify-on", Kind: PresetShopify, ClientID: "s_cid", ClientSecret: "s_sec", Host: "demo.myshopify.com", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/shopify/online-token", UserInfoURL: srv.URL + "/shopify/shop"})
	if err != nil {
		t.Fatal(err)
	}
	if prof, _, err := cl.ExchangeAndFetchUserInfo(ctx, shopOnline, ExchangeParams{Code: "c", RedirectURI: redir}, FetchProfileOptions{}); err != nil || prof.Subject != "555" || prof.Email != "owner@shop.test" || !prof.EmailVerified || prof.DisplayName != "Shop Admin" {
		t.Fatalf("shopify online: %+v err=%v", prof, err)
	}
	shopFallback, err := NewProvider(ProviderConfig{ID: "shopify-fb", Kind: PresetShopify, ClientID: "s_cid", ClientSecret: "s_sec", Host: "demo.myshopify.com", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/shopify/shop"})
	if err != nil {
		t.Fatal(err)
	}
	if prof, _, err := cl.ExchangeAndFetchUserInfo(ctx, shopFallback, ExchangeParams{Code: "c", RedirectURI: redir}, FetchProfileOptions{}); err != nil || prof.Subject != "888" || prof.Email != "store@shop.test" || prof.DisplayName != "Demo Store" {
		t.Fatalf("shopify fallback: %+v err=%v", prof, err)
	}

	// 5. Table-driven verification of all other newly added providers.
	cases := []struct {
		cfg      ProviderConfig
		sub      string
		name     string
		email    string
		verified bool
		avatar   string
	}{
		{ProviderConfig{ID: "linkedin", Kind: PresetLinkedIn, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/oidc/userinfo"}, "sub_1", "OIDC User", "oidc@example.test", true, "https://oidc.example/p.png"},
		{ProviderConfig{ID: "discord", Kind: PresetDiscord, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/discord/me"}, "998877", "Discord Dev", "dc@example.com", true, "https://cdn.discordapp.com/avatars/998877/avhash123.png"},
		{ProviderConfig{ID: "gitlab", Kind: PresetGitLab, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/oidc/userinfo"}, "sub_1", "OIDC User", "oidc@example.test", true, "https://oidc.example/p.png"},
		{ProviderConfig{ID: "slack", Kind: PresetSlack, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/oidc/userinfo"}, "sub_1", "OIDC User", "oidc@example.test", true, "https://oidc.example/p.png"},
		{ProviderConfig{ID: "amazon", Kind: PresetAmazon, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/amazon/profile"}, "amzn1.account.1", "Amazon User", "amz@example.com", false, ""},
		{ProviderConfig{ID: "aws_cognito", Kind: PresetAWSCognito, ClientID: "c", ClientSecret: "s", Domain: "https://demo.auth.us-east-1.amazoncognito.com", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/oidc/userinfo"}, "sub_1", "OIDC User", "oidc@example.test", true, "https://oidc.example/p.png"},
		{ProviderConfig{ID: "line", Kind: PresetLine, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/line/profile"}, "U12345", "Line User", "", false, "https://line.example/p.png"},
		{ProviderConfig{ID: "kakao", Kind: PresetKakao, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/kakao/me"}, "334455", "Kakao Nick", "kk@kakao.test", true, "https://k.example/p.jpg"},
		{ProviderConfig{ID: "naver", Kind: PresetNaver, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/naver/me"}, "nv_1", "Naver User", "nv@naver.test", false, "https://n.example/p.jpg"},
		{ProviderConfig{ID: "paypal", Kind: PresetPayPal, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/paypal/userinfo"}, "pp_1", "PayPal Buyer", "buyer@paypal.test", true, ""},
		{ProviderConfig{ID: "yahoo", Kind: PresetYahoo, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/oidc/userinfo"}, "sub_1", "OIDC User", "oidc@example.test", true, "https://oidc.example/p.png"},
		{ProviderConfig{ID: "spotify", Kind: PresetSpotify, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/spotify/me"}, "sp_1", "DJ", "dj@spotify.test", false, "https://sp.example/p.jpg"},
		{ProviderConfig{ID: "twitch", Kind: PresetTwitch, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/oidc/userinfo"}, "sub_1", "OIDC User", "oidc@example.test", true, "https://oidc.example/p.png"},
		{ProviderConfig{ID: "bitbucket", Kind: PresetBitbucket, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/bitbucket/user", BitbucketEmailsURL: srv.URL + "/bitbucket/emails"}, "{bb-1}", "Bit User", "conf@bb.test", true, "https://bb.example/a.png"},
		{ProviderConfig{ID: "zoom", Kind: PresetZoom, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/zoom/me"}, "zm_1", "Zoom Admin", "zm@example.com", true, "https://zm.example/p.jpg"},
		{ProviderConfig{ID: "dropbox", Kind: PresetDropbox, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/dropbox/me"}, "dbid:AAA", "Dropbox User", "db@example.com", true, "https://db.example/p.png"},
		{ProviderConfig{ID: "instagram", Kind: PresetInstagram, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/instagram/me"}, "ig_1", "iguser", "", false, "https://ig.example/p.jpg"},
		{ProviderConfig{ID: "pinterest", Kind: PresetPinterest, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/pinterest/me"}, "pin_1", "pinner", "", false, "https://pin.example/p.jpg"},
		{ProviderConfig{ID: "ebay", Kind: PresetEbay, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/ebay/user"}, "eb_1", "ebayer", "eb@ebay.test", false, ""},
		{ProviderConfig{ID: "vk", Kind: PresetVK, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/vk/token", UserInfoURL: srv.URL + "/vk/users.get"}, "4242", "Ivan Petrov", "vk@example.ru", false, "https://vk.example/p.jpg"},
		{ProviderConfig{ID: "yandex", Kind: PresetYandex, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/yandex/info"}, "ya_1", "Yandex User", "ya@yandex.ru", false, "https://avatars.yandex.net/get-yapic/12345/abc/islands-200"},
		{ProviderConfig{ID: "battlenet", Kind: PresetBattlenet, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/battlenet/userinfo"}, "bn_1", "Hero#1234", "", false, ""},
		{ProviderConfig{ID: "stackoverflow", Kind: PresetStackOverflow, ClientID: "c", ClientSecret: "s", APIKey: "so_app_key", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/so/me"}, "12345", "SO Dev", "", false, "https://so.example/p.png"},
		{ProviderConfig{ID: "asana", Kind: PresetAsana, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/asana/me"}, "as_1", "Asana User", "as@asana.test", false, "https://as.example/p.png"},
		{ProviderConfig{ID: "patreon", Kind: PresetPatreon, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/patreon/identity"}, "pat_1", "Creator", "cr@patreon.test", true, "https://pat.example/p.jpg"},
		{ProviderConfig{ID: "uber", Kind: PresetUber, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/uber/me"}, "ub_1", "Uber Rider", "ub@uber.test", true, "https://ub.example/p.jpg"},
		{ProviderConfig{ID: "coinbase", Kind: PresetCoinbase, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/coinbase/user"}, "cb_1", "CB User", "cb@coinbase.test", false, "https://cb.example/p.png"},
		{ProviderConfig{ID: "strava", Kind: PresetStrava, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/strava/athlete"}, "707", "Run Fast", "", false, "https://strava.example/p.jpg"},
		{ProviderConfig{ID: "fitbit", Kind: PresetFitbit, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/fitbit/profile"}, "FB123", "Fit User", "", false, "https://fb.example/a.jpg"},
		{ProviderConfig{ID: "mailchimp", Kind: PresetMailchimp, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/mailchimp/meta"}, "99", "MC Admin", "mc@mailchimp.test", false, ""},
		{ProviderConfig{ID: "heroku", Kind: PresetHeroku, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/heroku/account"}, "hk_1", "Heroku User", "hk@example.com", true, ""},
		{ProviderConfig{ID: "pipedrive", Kind: PresetPipedrive, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/pipedrive/me"}, "505", "Pipe User", "pd@pipedrive.test", false, "https://pd.example/p.png"},
		{ProviderConfig{ID: "mailru", Kind: PresetMailru, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/mailru/userinfo"}, "mr_1", "MailRu User", "mr@mail.ru", false, "https://mr.example/p.jpg"},
		{ProviderConfig{ID: "odnoklassniki", Kind: PresetOdnoklassniki, ClientID: "c", ClientSecret: "ok_sec", APIKey: "ok_pub_key", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/ok/fb.do"}, "ok_777", "OK User", "ok@ok.ru", false, "https://ok.example/p.jpg"},
		{ProviderConfig{ID: "rakuten", Kind: PresetRakuten, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/basic/token", UserInfoURL: srv.URL + "/oidc/userinfo"}, "sub_1", "OIDC User", "oidc@example.test", true, "https://oidc.example/p.png"},
		{ProviderConfig{ID: "foursquare", Kind: PresetFoursquare, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/foursquare/self"}, "fsq_1", "Jane Doe", "jane@fsq.test", false, "https://img.fsq/200x200.jpg"},
		{ProviderConfig{ID: "openstreetmap", Kind: PresetOpenStreetMap, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/osm/user"}, "6543", "Mapper", "", false, "https://osm.example/p.png"},
		{ProviderConfig{ID: "asgardeo", Kind: PresetAsgardeo, ClientID: "c", ClientSecret: "s", Tenant: "myorg", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/oidc/userinfo"}, "sub_1", "OIDC User", "oidc@example.test", true, "https://oidc.example/p.png"},
		{ProviderConfig{ID: "splitwise", Kind: PresetSplitwise, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/splitwise/user"}, "321", "Split User", "sp@sw.test", false, "https://sw.example/p.png"},
		{ProviderConfig{ID: "cern", Kind: PresetCERN, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/oidc/userinfo"}, "sub_1", "OIDC User", "oidc@example.test", true, "https://oidc.example/p.png"},
		{ProviderConfig{ID: "badgr", Kind: PresetBadgr, ClientID: "c", ClientSecret: "s", AuthURL: srv.URL + "/a", TokenURL: srv.URL + "/post/token", UserInfoURL: srv.URL + "/badgr/self"}, "bg_1", "Badge Holder", "bh@badgr.test", true, ""},
	}
	for _, tc := range cases {
		p, err := NewProvider(tc.cfg)
		if err != nil {
			t.Fatalf("%s NewProvider: %v", tc.cfg.Kind, err)
		}
		got, _, err := cl.ExchangeAndFetchUserInfo(ctx, p, ExchangeParams{Code: "c", RedirectURI: redir}, FetchProfileOptions{})
		if err != nil {
			t.Fatalf("%s ExchangeAndFetchUserInfo: %v", tc.cfg.Kind, err)
		}
		if got.Subject != tc.sub || got.DisplayName != tc.name || got.Email != tc.email || got.EmailVerified != tc.verified || got.AvatarURL != tc.avatar {
			t.Fatalf("%s profile mismatch: got %+v want sub=%q name=%q email=%q verified=%v avatar=%q",
				tc.cfg.Kind, got, tc.sub, tc.name, tc.email, tc.verified, tc.avatar)
		}
	}
}
