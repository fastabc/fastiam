// In-memory 4-tier admin fixture for FastUI native contract tests.
// No listening sockets; commands and HTTP calls are newline-delimited JSON.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/admin"
	"github.com/fastabc/fastiam/store/memory"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	ctx := context.Background()
	secret := make([]byte, 48)
	_, err := rand.Read(secret)
	must(err)
	rt, err := fastiam.NewMultiRealm(memory.New(), fastiam.MultiRealmConfig{
		SigningSecret: secret,
		Hasher:        password.PBKDF2Hasher{Iterations: 1000},
	})
	must(err)
	defer rt.Close()

	_, _, err = rt.Identity.BootstrapSystemOwner(ctx, "admin@tiers.test", "StrongPass-2026!", "Owner")
	must(err)
	sess, err := rt.Identity.Login(ctx, id.LoginInput{RealmID: id.SystemRealmID, Identifier: "admin@tiers.test", Password: "StrongPass-2026!", HTTPS: true})
	must(err)

	// Seed two immutable BuiltIn roles for Tier 1 assignment tests.
	for _, r := range []authz.PolicyRole{
		{ID: "builtin-viewer", RealmID: id.SystemRealmID, ScopeID: authz.RootScopeID, SystemRealmOnly: true, Name: "Viewer", BuiltIn: true, Rules: map[string]authz.Effect{"iam:accounts.read": authz.EffectAllow}},
		{ID: "builtin-operator", RealmID: id.SystemRealmID, ScopeID: authz.RootScopeID, SystemRealmOnly: true, Name: "Operator", BuiltIn: true, Rules: map[string]authz.Effect{"iam:accounts.read": authz.EffectAllow, "iam:accounts.write": authz.EffectAllow}},
	} {
		must(rt.Store.UpsertRole(ctx, r))
	}

	off := false
	handlers := map[string]http.Handler{}
	newH := func(cfg admin.Config) http.Handler {
		cfg.Runtime = rt
		h, err := admin.NewHandler(cfg)
		must(err)
		return h
	}
	handlers["simple"] = newH(admin.Config{Tier: admin.TierSimple})
	handlers["standard"] = newH(admin.Config{Tier: admin.TierStandard})
	handlers["scoped"] = newH(admin.Config{Tier: admin.TierScoped})
	handlers["scoped-host"] = newH(admin.Config{Tier: admin.TierScoped, Features: admin.FeatureFlags{AllowScopesWrite: &off, AllowAuthPolicyWrite: &off}})
	handlers["enterprise"] = newH(admin.Config{Tier: admin.TierEnterprise})
	handlers["enterprise-path"] = newH(admin.Config{Tier: admin.TierEnterprise, RealmRouting: admin.RealmRoutingPath})

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		var msg struct {
			Tier, Method, Path, Body string
			Headers                  map[string]string
		}
		must(json.Unmarshal(sc.Bytes(), &msg))
		h, ok := handlers[msg.Tier]
		if !ok {
			must(enc.Encode(map[string]any{"Status": 404, "Body": `{"code":"UNKNOWN_TIER"}`}))
			continue
		}
		r := httptest.NewRequest(msg.Method, "https://tiers.test"+msg.Path, strings.NewReader(msg.Body))
		r.Header.Set("Authorization", "Bearer "+sess.Token)
		if msg.Body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		for k, v := range msg.Headers {
			if v == "" {
				r.Header.Del(k)
			} else {
				r.Header.Set(k, v)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		_, _ = io.Copy(io.Discard, r.Body)
		must(enc.Encode(struct {
			Status int
			Body   string
		}{w.Code, w.Body.String()}))
	}
	must(sc.Err())
}
