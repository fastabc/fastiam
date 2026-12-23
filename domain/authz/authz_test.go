package authz_test

import (
	"slices"
	"testing"

	"github.com/fastabc/fastiam/domain/authz"
)

func TestScopeNodeAncestors(t *testing.T) {
	node := authz.ScopeNode{ID: "proj_1", Path: "/root/org_1/folder_a/proj_1"}
	got := node.AncestorIDs()
	want := []string{"root", "org_1", "folder_a", "proj_1"}
	if !slices.Equal(got, want) {
		t.Fatalf("AncestorIDs() = %v, want %v", got, want)
	}
}
