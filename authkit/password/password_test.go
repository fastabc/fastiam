package password

import (
	"errors"
	"strings"
	"testing"
)

func TestPBKDF2AndCompositeHasher(t *testing.T) {
	fast := PBKDF2Hasher{Iterations: 5_000}
	strong := PBKDF2Hasher{Iterations: 10_000}

	h1, err := fast.Hash("S3cure!Pass")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h1, "pbkdf2_sha256$5000$") {
		t.Fatalf("unexpected hash format: %q", h1)
	}
	if !fast.Verify("S3cure!Pass", h1) || fast.Verify("wrong", h1) {
		t.Fatal("PBKDF2 verify mismatch")
	}
	if fast.NeedsRehash(h1) || !strong.NeedsRehash(h1) {
		t.Fatal("PBKDF2 NeedsRehash mismatch")
	}

	comp := CompositeHasher{
		Primary:       strong,
		VerifyOnly:    []Hasher{fast},
		RehashOnLogin: false,
	}
	if !comp.Verify("S3cure!Pass", h1) {
		t.Fatal("CompositeHasher should verify primary/legacy hash")
	}
	if !comp.NeedsRehash(h1) {
		t.Fatal("CompositeHasher should report NeedsRehash for lower iteration count")
	}
	if comp.ShouldRehashOnLogin(h1) {
		t.Fatal("RehashOnLogin=false must not request rehash")
	}
	comp.RehashOnLogin = true
	if !comp.ShouldRehashOnLogin(h1) {
		t.Fatal("RehashOnLogin=true should request rehash")
	}
}

func TestPolicyValidate(t *testing.T) {
	pol := Policy{
		MinLength:        10,
		RequireUppercase: true,
		RequireLowercase: true,
		RequireDigit:     true,
		RequireSpecial:   true,
	}
	if err := pol.Validate("short"); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("expected ErrInvalidPassword, got %v", err)
	}
	if err := pol.Validate("ValidPass!1"); err != nil {
		t.Fatalf("unexpected error for valid password: %v", err)
	}
	if err := pol.Validate("Valid\x00Pass!1"); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("expected NUL rejection, got %v", err)
	}
}
