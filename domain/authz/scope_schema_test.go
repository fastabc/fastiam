package authz_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/domain/authz"
)

func TestScopeSchemasSupportChannelsAndPublishing(t *testing.T) {
	for _, parent := range []string{"org", "folder", "project"} {
		if err := authz.EnterpriseScopeSchema().ValidateChild(parent, "channel"); err != nil {
			t.Fatalf("EnterpriseScopeSchema should allow channel under %s: %v", parent, err)
		}
	}
	if err := authz.EnterpriseScopeSchema().ValidateChild("channel", "channel"); !errors.Is(err, authz.ErrInvalidScopeKind) {
		t.Fatalf("EnterpriseScopeSchema should reject nested channel, got %v", err)
	}

	for _, edge := range [][2]string{{"platform", "org"}, {"platform", "tenant"}, {"org", "org"}, {"org", "tenant"}, {"tenant", "site"}, {"tenant", "project"}, {"tenant", "folder"}, {"folder", "project"}, {"folder", "folder"}, {"folder", "site"}, {"project", "site"}} {
		if err := authz.StandardScopeSchema().ValidateChild(edge[0], edge[1]); err != nil {
			t.Errorf("rejects %s -> %s: %v", edge[0], edge[1], err)
		}
	}
	for _, edge := range [][2]string{{"platform", "site"}, {"org", "project"}, {"tenant", "tenant"}, {"site", "site"}, {"folder", "tenant"}} {
		if err := authz.StandardScopeSchema().ValidateChild(edge[0], edge[1]); !errors.Is(err, authz.ErrInvalidScopeKind) {
			t.Errorf("allows %s -> %s", edge[0], edge[1])
		}
	}
}

func TestScopeSchemaDetachmentAndLimits(t *testing.T) {
	schema := authz.StandardScopeSchema()
	clone := schema.Clone()
	clone.AllowedChildren["tenant"][0] = "private"
	delete(clone.AllowedChildren, "project")
	schema.AllowedChildren["platform"][0] = "custom"
	if schema.ValidateChild("tenant", "site") != nil || schema.ValidateChild("project", "site") != nil || authz.StandardScopeSchema().ValidateChild("platform", "org") != nil {
		t.Fatal("scope schema mutated through a shared map or child slice")
	}
	for in, want := range map[int]int{-1: authz.MaxScopeDepth, 0: authz.MaxScopeDepth, 1: 1, authz.MaxScopeDepth + 1: authz.MaxScopeDepth} {
		schema.MaxDepth = in
		if got := schema.EffectiveMaxDepth(); got != want {
			t.Errorf("depth %d: got %d, want %d", in, got, want)
		}
	}
	if err := authz.UnrestrictedScopeSchema().ValidateChild("custom", "leaf"); err != nil {
		t.Errorf("unrestricted schema: %v", err)
	}
}

func TestScopeIDContract(t *testing.T) {
	for _, id := range []string{"a", "Z-_0", strings.Repeat("x", 64)} {
		if err := authz.ValidateScopeID(id); err != nil {
			t.Errorf("valid id %q: %v", id, err)
		}
	}
	for _, id := range []string{"", "_bad", "-bad", "a/b", "with space", strings.Repeat("x", 65)} {
		if err := authz.ValidateScopeID(id); !errors.Is(err, authz.ErrInvalidScopeID) {
			t.Errorf("invalid id %q: %v", id, err)
		}
	}
}
