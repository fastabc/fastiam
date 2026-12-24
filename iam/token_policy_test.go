package iam_test

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastkit/cryptox"
)

func TestTokenPolicyRealmIsolation(t *testing.T) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	ring, err := cryptox.NewTokenRing("k1", secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()

	tp := iam.TokenPolicy{
		Ring:               ring,
		SessionTokenPrefix: "appsess_",
		PATTokenPrefix:     "appapi_",
	}
	raw, digest, err := tp.IssueSession("alpha")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, "appsess_alpha.k1.") {
		t.Fatalf("unexpected session token format: %q", raw)
	}
	got, err := tp.HashSession("alpha", raw)
	if err != nil || got != digest {
		t.Fatalf("HashSession(alpha) = (%q,%v), want %q", got, err, digest)
	}
	if _, err := tp.HashSession("beta", raw); err == nil {
		t.Fatal("cross-realm session hash must fail")
	}

	pat, patDigest, err := tp.IssuePAT("alpha")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pat, "appapi_alpha.k1.") {
		t.Fatalf("unexpected PAT prefix: %q", pat)
	}
	if gotPAT, err := tp.HashPAT("alpha", pat); err != nil || gotPAT != patDigest {
		t.Fatalf("HashPAT failed: (%q,%v)", gotPAT, err)
	}
	if _, err := tp.HashPAT("beta", pat); err == nil {
		t.Fatal("cross-realm PAT hash must fail")
	}
}
