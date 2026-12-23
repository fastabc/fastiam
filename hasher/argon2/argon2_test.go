package argon2

import (
	"errors"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/authkit/password"
)

func TestArgon2PHCAndCompositeHasher(t *testing.T) {
	low, err := New(Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := low.Hash("Str0ng!Password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("unexpected PHC format: %q", hash)
	}
	if !low.Verify("Str0ng!Password", hash) || low.Verify("wrong", hash) {
		t.Fatal("argon2 verify mismatch")
	}
	if low.NeedsRehash(hash) {
		t.Fatal("same params should not require rehash")
	}

	// DoS bound rejection (excessive memory & invalid threads).
	if _, err := New(Params{Memory: 1024 * 1024}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected ErrInvalidParams for excessive memory, got %v", err)
	}
	if low.Verify("pw", "$argon2id$v=19$m=99999999,t=99,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") {
		t.Fatal("excessive PHC cost parameters must fail closed")
	}

	// CompositeHasher mixing argon2id primary + PBKDF2 legacy verify-only.
	legacy := password.PBKDF2Hasher{Iterations: 5_000}
	legacyHash, err := legacy.Hash("OldPass!1")
	if err != nil {
		t.Fatal(err)
	}
	comp := password.CompositeHasher{
		Primary:       low,
		VerifyOnly:    []password.Hasher{legacy},
		RehashOnLogin: false,
	}
	if !comp.Verify("Str0ng!Password", hash) || !comp.Verify("OldPass!1", legacyHash) {
		t.Fatal("CompositeHasher failed to verify both argon2id and pbkdf2")
	}
	if !comp.NeedsRehash(legacyHash) || comp.ShouldRehashOnLogin(legacyHash) {
		t.Fatal("RehashOnLogin=false contract broken")
	}
	comp.RehashOnLogin = true
	if !comp.ShouldRehashOnLogin(legacyHash) {
		t.Fatal("RehashOnLogin=true should upgrade legacy PBKDF2 hash")
	}
}
