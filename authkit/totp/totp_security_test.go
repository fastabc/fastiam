package totp

import (
	"errors"
	"testing"
	"time"
)

func TestTOTPRejectsShortSecret(t *testing.T) {
	if _, err := GenerateCode("AA", time.Now()); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("1-byte secret expected ErrInvalidSecret, got %v", err)
	}
	if Verify("AA", "000000", time.Now()) {
		t.Fatal("Verify accepted 1-byte secret")
	}
	sec, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	code, err := GenerateCode(sec, time.Now())
	if err != nil || !Verify(sec, code, time.Now()) {
		t.Fatalf("valid 160-bit secret failed: err=%v", err)
	}
}
