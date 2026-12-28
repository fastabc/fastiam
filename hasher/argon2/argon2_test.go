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

	// SaltLen upgrade must trigger NeedsRehash (F-ROB-07).
	longerSalt, err := New(Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 24, KeyLen: 32})
	if err != nil {
		t.Fatal(err)
	}
	if !longerSalt.NeedsRehash(hash) {
		t.Fatal("longer SaltLen must trigger NeedsRehash")
	}

	// Nil and zero-value Hasher must fail closed without panicking.
	var nilHasher *Hasher
	if _, err := nilHasher.Hash("pw"); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("nil Hasher.Hash = %v, want ErrInvalidParams", err)
	}
	if nilHasher.Verify("Str0ng!Password", hash) {
		t.Fatal("nil Hasher.Verify must return false")
	}
	zeroHasher := &Hasher{}
	if _, err := zeroHasher.Hash("pw"); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("zero Hasher.Hash = %v, want ErrInvalidParams", err)
	}
	if zeroHasher.Verify("Str0ng!Password", hash) {
		t.Fatal("zero Hasher.Verify must return false")
	}
	if !zeroHasher.NeedsRehash(hash) {
		t.Fatal("zero Hasher.NeedsRehash must return true")
	}

	// Empty and >MaxPasswordBytes passwords must be rejected.
	if _, err := low.Hash(""); err == nil {
		t.Fatal("empty password should be rejected")
	}
	hugePW := strings.Repeat("a", password.MaxPasswordBytes+1)
	if _, err := low.Hash(hugePW); err == nil {
		t.Fatal("oversized password should be rejected")
	}
	if low.Verify(hugePW, hash) {
		t.Fatal("oversized password must fail Verify")
	}

	// Strict PHC parser rejects malformed cost params (duplicate, out-of-order, leading zero, wrong version).
	for _, badPHC := range []string{
		"$argon2id$v=19$m=99999999,t=99,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=08192,t=1,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$t=1,m=8192,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=8192,m=8192,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=18$m=8192,t=1,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2i$v=19$m=8192,t=1,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	} {
		if low.Verify("pw", badPHC) {
			t.Fatalf("malformed PHC %q must fail Verify", badPHC)
		}
		if !low.NeedsRehash(badPHC) {
			t.Fatalf("malformed PHC %q should report NeedsRehash=true", badPHC)
		}
	}

	// DoS bound rejection (excessive memory & invalid threads).
	if _, err := New(Params{Memory: 1024 * 1024}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected ErrInvalidParams for excessive memory, got %v", err)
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

// Exercise parsing directly so an unrelated password mismatch cannot conceal
// acceptance of noncanonical or oversized persisted credential encodings.
func TestPHCParserBoundsAndCanonicalFormat(t *testing.T) {
	h, err := New(Params{Memory: minMemoryKiB, Time: 1, Threads: 1, SaltLen: maxSaltLen, KeyLen: maxKeyLen})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := h.Hash("SyntheticCredential!1")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := parsePHC(raw); !ok {
		t.Fatal("canonical digest rejected")
	}
	for _, bad := range []string{
		strings.Replace(raw, "m=8192", "m=08192", 1),
		strings.Replace(raw, "m=8192,t=1,p=1", "t=1,m=8192,p=1", 1),
		strings.Replace(raw, "v=19", "v=019", 1),
	} {
		if _, _, _, ok := parsePHC(bad); ok {
			t.Fatal("noncanonical digest accepted")
		}
	}
	large := strings.Repeat("x", 4096)
	if n := testing.AllocsPerRun(20, func() { _, _, _, _ = parsePHC(large) }); n != 0 {
		t.Fatalf("oversized digest allocated %v times", n)
	}
}
