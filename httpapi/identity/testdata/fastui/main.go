// In-memory FastUI contract fixture: synthetic accounts, no network listener.
// Commands and transport are newline-delimited JSON; no production import uses this binary.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/authkit/totp"
	id "github.com/fastabc/fastiam/domain/identity"
	identityhttp "github.com/fastabc/fastiam/httpapi/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store/memory"
)

type fixtureRoundTripper func(*http.Request) (*http.Response, error)

func (f fixtureRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	ctx := context.Background()
	now := time.Now().UTC()
	st := memory.New()
	oauthCl := oauth2.NewClient(oauth2.WithHTTPClient(&http.Client{
		Transport: fixtureRoundTripper(func(r *http.Request) (*http.Response, error) {
			jsonResp := func(status int, body string) *http.Response {
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}
			}
			switch r.URL.Path {
			case "/gh/token":
				_ = r.ParseForm()
				return jsonResp(http.StatusOK, `{"access_token":"tok_`+r.FormValue("code")+`"}`), nil
			case "/gh/user":
				switch r.Header.Get("Authorization") {
				case "Bearer tok_gh_owner":
					return jsonResp(http.StatusOK, `{"id":9001,"login":"owner-gh","name":"Owner GH"}`), nil
				default:
					return jsonResp(http.StatusUnauthorized, `{"error":"unauthorized"}`), nil
				}
			case "/gh/emails":
				return jsonResp(http.StatusOK, `[{"email":"owner-gh@personal.test","primary":true,"verified":true}]`), nil
			case "/x/token":
				if u, p, ok := r.BasicAuth(); !ok || u != "x_fixture" || p != "x_secret" {
					return jsonResp(http.StatusUnauthorized, `{"error":"invalid_client"}`), nil
				}
				_ = r.ParseForm()
				if r.FormValue("code_verifier") == "" {
					return jsonResp(http.StatusBadRequest, `{"error":"invalid_grant"}`), nil
				}
				return jsonResp(http.StatusOK, `{"access_token":"tok_`+r.FormValue("code")+`"}`), nil
			case "/x/me":
				if r.Header.Get("Authorization") != "Bearer tok_x_owner" {
					return jsonResp(http.StatusUnauthorized, `{"error":"unauthorized"}`), nil
				}
				return jsonResp(http.StatusOK, `{"data":{"id":"x_9002","name":"Owner X","username":"ownerx","confirmed_email":"owner-x@personal.test"}}`), nil
			default:
				return jsonResp(http.StatusNotFound, `{"error":"not_found"}`), nil
			}
		}),
	}))
	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{SigningSecret: bytes.Repeat([]byte("s"), 48), EncryptionKeyID: "ek1", EncryptionKey: bytes.Repeat([]byte{0x01}, 32), Hasher: password.PBKDF2Hasher{Iterations: 1000}, OAuthClient: oauthCl, Now: func() time.Time { return now }})
	must(err)
	_, _, err = auth.BootstrapSystemOwner(ctx, "owner@example.test", "StrongPass-2026!", "Owner")
	must(err)
	h, err := identityhttp.NewHandler(identityhttp.Config{RealmID: id.SystemRealmID, Auth: auth})
	must(err)
	mux := http.NewServeMux()
	mux.Handle("/auth/", h)
	// Exercise the same middleware a BFF mounts; no actual administrative mutation is performed.
	mux.Handle("POST /api/v1/iam/accounts/{id}/revoke-access", middleware.Authenticate(auth, id.NewRealmSet(id.SystemRealmID), true)(middleware.StepUp(auth, "test.revoke", func(r *http.Request) string { return r.PathValue("id") }, false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))))
	sc := bufio.NewScanner(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		var msg struct {
			Op, Secret, Method, Path, Body string
			Headers                        map[string]string
		}
		must(json.Unmarshal(sc.Bytes(), &msg))
		switch msg.Op {
		case "code":
			now = now.Add(time.Minute)
			code, err := totp.GenerateCode(msg.Secret, now)
			must(err)
			must(enc.Encode(code))
		case "open-registration":
			rm, err := st.GetRealm(ctx, id.SystemRealmID)
			must(err)
			rm.AuthPolicy.SelfRegisterEnabled = true
			_, err = auth.Realms().UpdateRealm(ctx, rm)
			must(err)
			must(enc.Encode(true))
		case "oauth-catalog":
			must(enc.Encode(auth.IdPs().OAuthProviderCatalog()))
		case "enable-oauth-x":
			_, err := auth.IdPs().UpsertOAuthProvider(ctx, id.SystemRealmID, iam.OAuthIdPInput{
				ID: "x", Name: "X (Twitter)", Kind: id.IdPKindX, Enabled: true, AutoRegister: true,
				Config: iam.OAuthIdPConfig{
					ClientID: "x_fixture", ClientSecret: "x_secret",
					AuthURL:     "https://x.fixture.test/x/auth",
					TokenURL:    "https://x.fixture.test/x/token",
					UserInfoURL: "https://x.fixture.test/x/me",
				},
			})
			must(err)
			must(enc.Encode(true))
		case "enable-oauth":
			_, err := auth.IdPs().UpsertOAuthProvider(ctx, id.SystemRealmID, iam.OAuthIdPInput{
				ID: "github", Name: "GitHub", Kind: id.IdPKindGitHub, Enabled: true, AutoRegister: true,
				Config: iam.OAuthIdPConfig{
					ClientID: "gh_fixture", ClientSecret: "gh_secret",
					AuthURL:         "https://github.fixture.test/gh/auth",
					TokenURL:        "https://github.fixture.test/gh/token",
					UserInfoURL:     "https://github.fixture.test/gh/user",
					GitHubEmailsURL: "https://github.fixture.test/gh/emails",
				},
			})
			must(err)
			must(enc.Encode(true))
		default:
			r := httptest.NewRequest(msg.Method, "https://fixture.test"+msg.Path, strings.NewReader(msg.Body))
			for k, v := range msg.Headers {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			cookies := make([]string, 0, len(w.Result().Cookies()))
			for _, c := range w.Result().Cookies() {
				cookies = append(cookies, c.Name+"="+c.Value)
			}
			must(enc.Encode(struct {
				Status   int
				Body     string
				Location string   `json:",omitempty"`
				Cookies  []string `json:",omitempty"`
			}{w.Code, w.Body.String(), w.Header().Get("Location"), cookies}))
		}
	}
	must(sc.Err())
}
