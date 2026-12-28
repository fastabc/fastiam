// Local HTTPS fixture for the optional native admin + FastUI browser probe.
// It is not a production server and is excluded from go test ./... by testdata.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/admin"
	identityapi "github.com/fastabc/fastiam/httpapi/identity"
	"github.com/fastabc/fastiam/store/memory"
)

const fixturePassword = "Fixture-Only-Strong123!"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: fixture <bundled-probe.js>")
	}
	bundle, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	secret := make([]byte, 48)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	rt, err := fastiam.NewSingleRealm(memory.New(), fastiam.SingleRealmConfig{
		SigningSecret: secret, Hasher: password.PBKDF2Hasher{Iterations: 1000},
	})
	if err != nil {
		return err
	}
	defer rt.Close()
	ctx := context.Background()
	if _, _, err := rt.Identity.BootstrapSystemOwner(ctx, "fixture-admin@example.test", fixturePassword, "Fixture admin"); err != nil {
		return err
	}
	auth, err := identityapi.NewHandler(identityapi.Config{
		Auth: rt.Identity, RealmID: id.SystemRealmID, CookieOnly: true,
		DisableSelfRegister: true, DisablePersonalTokens: true, EnableProfileWrite: true,
	})
	if err != nil {
		return err
	}
	api, err := admin.NewHandler(admin.Config{Runtime: rt, Mode: admin.ModeSingleRealm})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/auth/", auth)
	mux.Handle("/api/v1/iam/", http.StripPrefix("/api/v1/iam", api))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		_, _ = io.WriteString(w, "<!doctype html><title>Native IAM adapter fixture</title><script type='module' src='/probe.js'></script>")
	})
	mux.HandleFunc("GET /probe.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(bundle)
	})
	main := httptest.NewTLSServer(mux)
	defer main.Close()
	// Separate origin on the same loopback site: a browser is able to send a
	// same-site cookie to the main server, so native CSRF (not just SameSite)
	// must reject the state change.
	secondary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><title>Secondary fixture origin</title>")
	}))
	defer secondary.Close()
	pin := func(s *httptest.Server) string {
		sum := sha256.Sum256(s.Certificate().RawSubjectPublicKeyInfo)
		return base64.StdEncoding.EncodeToString(sum[:])
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{
		"main": main.URL, "secondary": secondary.URL,
		"spki": pin(main) + "," + pin(secondary),
	}); err != nil {
		return err
	}
	// Parent owns process lifetime; no daemon, fixed port, or persistent DB.
	_, err = io.Copy(io.Discard, os.Stdin)
	return err
}
