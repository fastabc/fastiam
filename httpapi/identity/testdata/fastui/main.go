// In-memory FastUI contract fixture: synthetic accounts, no network listener.
// Commands and transport are newline-delimited JSON; no production import uses this binary.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/authkit/totp"
	id "github.com/fastabc/fastiam/domain/identity"
	identityhttp "github.com/fastabc/fastiam/httpapi/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store/memory"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	ctx := context.Background()
	now := time.Now().UTC()
	st := memory.New()
	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{SigningSecret: strings.Repeat("s", 48), EncryptionKeyID: "ek1", EncryptionKey: strings.Repeat("01", 32), Hasher: password.PBKDF2Hasher{Iterations: 1000}, Now: func() time.Time { return now }})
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
		default:
			r := httptest.NewRequest(msg.Method, "https://fixture.test"+msg.Path, strings.NewReader(msg.Body))
			for k, v := range msg.Headers {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			must(enc.Encode(struct {
				Status int
				Body   string
			}{w.Code, w.Body.String()}))
		}
	}
	must(sc.Err())
}
