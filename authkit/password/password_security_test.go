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

func TestPBKDF2ParserRejectsOversizedAndNoncanonicalDigests(t *testing.T) {
	h := PBKDF2Hasher{Iterations: MinPBKDF2Iterations}
	encoded, err := h.Hash("SyntheticCredential!1")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := parsePBKDF2Hash(encoded); !ok {
		t.Fatal("canonical digest rejected")
	}
	// RawStdEncoding accepts line breaks, but persisted digests have a single
	// canonical encoding. Reject line breaks before decoding.
	parts := strings.Split(encoded, "$")
	parts[2] += "\n"
	if _, _, _, ok := parsePBKDF2Hash(strings.Join(parts, "$")); ok {
		t.Fatal("noncanonical encoded salt accepted")
	}
	large := strings.Repeat("x", 4096)
	if n := testing.AllocsPerRun(20, func() { _, _, _, _ = parsePBKDF2Hash(large) }); n != 0 {
		t.Fatalf("oversized digest allocated %v times", n)
	}
}
