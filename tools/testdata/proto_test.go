package consumer_test

import (
	authzv1 "github.com/fastabc/fastiam/api/gen/authzv1"
	"testing"
)

func TestGeneratedSDK(t *testing.T) {
	msg := &authzv1.CheckRequest{Permission: "fixture:read", ScopeId: "fixture"}
	if msg.GetPermission() != "fixture:read" || msg.GetScopeId() != "fixture" {
		t.Fatal("unexpected message fields")
	}
	msg.Reset()
	if msg.GetPermission() != "" {
		t.Fatal("message not reset")
	}
}
