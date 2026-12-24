package password

import (
	"errors"
	"strings"
	"testing"
)

func TestPBKDF2RejectsEmptyAndOversizedPasswords(t *testing.T) {
	h := PBKDF2Hasher{Iterations: 1000}
	if _, err := h.Hash(""); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("empty password hash = %v, want ErrInvalidPassword", err)
	}
	tooLong := strings.Repeat("A", MaxPasswordBytes+1)
	if _, err := h.Hash(tooLong); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("oversized password hash = %v, want ErrInvalidPassword", err)
	}
	validHash, err := h.Hash("ValidPass-2026!")
	if err != nil {
		t.Fatal(err)
	}
	if h.Verify(tooLong, validHash) || h.Verify("", validHash) {
		t.Fatal("Verify accepted empty or oversized password")
	}
}
