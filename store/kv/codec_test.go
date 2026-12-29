package kv

import "testing"

func TestIsOwnedRelKeyRejectsEmptySessionTokenSuffix(t *testing.T) {
	if isOwnedRelKey("idx/session_token/") {
		t.Fatal("expected empty session token index key to be rejected")
	}
	if !isOwnedRelKey("idx/session_token/abc123") {
		t.Fatal("expected valid session token index key to be accepted")
	}
}
