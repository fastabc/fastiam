package scope_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/fastabc/fastiam/scope"
	"github.com/fastabc/fastiam/store/memory"
	"github.com/fastabc/fastiam/domain/authz"
	storage "github.com/fastabc/fastiam/store"
)

type stubAnchorGuard struct {
	moveErr   error
	deleteErr error
	purgeErr  error
	events    []string
	lastIDs   []string
}

func (g *stubAnchorGuard) BeforeMove(_ context.Context, _ storage.Store, node, newParent authz.ScopeNode, subtreeIDs []string) error {
	g.events = append(g.events, "move:"+node.ID+"->"+newParent.ID)
	g.lastIDs = slices.Clone(subtreeIDs)
	return g.moveErr
}

func (g *stubAnchorGuard) BeforeSoftDelete(_ context.Context, _ storage.Store, target authz.ScopeNode, subtreeIDs []string) error {
	g.events = append(g.events, "soft_delete:"+target.ID)
	g.lastIDs = slices.Clone(subtreeIDs)
	return g.deleteErr
}

func (g *stubAnchorGuard) BeforePurge(_ context.Context, _ storage.Store, target authz.ScopeNode, subtreeIDs []string) error {
	g.events = append(g.events, "purge:"+target.ID)
	g.lastIDs = slices.Clone(subtreeIDs)
	return g.purgeErr
}

func TestAnchorGuardBlocksMoveSoftDeleteAndPurgeInsideTx(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	svc := scope.NewService(st, authz.StandardScopeSchema())
	if _, err := svc.EnsureRoot(ctx, "Platform"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateNode(ctx, authz.ScopeNode{ID: "tenant_a", ParentID: authz.RootScopeID, Kind: "tenant", Slug: "tenant-a", Name: "Tenant A"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateNode(ctx, authz.ScopeNode{ID: "tenant_b", ParentID: authz.RootScopeID, Kind: "tenant", Slug: "tenant-b", Name: "Tenant B"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateNode(ctx, authz.ScopeNode{ID: "site_a", ParentID: "tenant_a", Kind: "site", Slug: "site-a", Name: "Site A"}); err != nil {
		t.Fatal(err)
	}

	guard := &stubAnchorGuard{
		moveErr:   authz.ErrScopeMoveBlocked,
		deleteErr: authz.ErrScopeAnchoredByTenant,
		purgeErr:  authz.ErrScopeAnchoredByTenant,
	}
	svc.AddAnchorGuard(guard)

	// Move blocked -> parent remains tenant_a.
	if _, err := svc.MoveSubtree(ctx, "site_a", "tenant_b"); !errors.Is(err, authz.ErrScopeMoveBlocked) {
		t.Fatalf("expected ErrScopeMoveBlocked, got %v", err)
	}
	node, err := st.GetScopeNode(ctx, "site_a")
	if err != nil || node.ParentID != "tenant_a" {
		t.Fatalf("site_a mutated despite blocked move: node=%+v err=%v", node, err)
	}

	// Soft-delete blocked -> tenant_a stays active.
	if err := svc.SoftDelete(ctx, "tenant_a"); !errors.Is(err, authz.ErrScopeAnchoredByTenant) {
		t.Fatalf("expected ErrScopeAnchoredByTenant on SoftDelete, got %v", err)
	}
	if !slices.Contains(guard.lastIDs, "tenant_a") || !slices.Contains(guard.lastIDs, "site_a") {
		t.Fatalf("BeforeSoftDelete did not receive full subtree IDs: %v", guard.lastIDs)
	}
	if _, err := st.GetScopeNode(ctx, "tenant_a"); err != nil {
		t.Fatalf("tenant_a deleted despite guard error: %v", err)
	}

	// Allow soft-delete, keep purge blocked -> purge rejected cleanly.
	guard.deleteErr = nil
	if err := svc.SoftDelete(ctx, "tenant_a"); err != nil {
		t.Fatalf("SoftDelete after clearing deleteErr: %v", err)
	}
	if err := svc.Purge(ctx, "tenant_a"); !errors.Is(err, authz.ErrScopeAnchoredByTenant) {
		t.Fatalf("expected ErrScopeAnchoredByTenant on Purge, got %v", err)
	}
	deleted, err := st.ListScopeNodes(ctx, storage.ScopeFilter{DeletedOnly: true})
	if err != nil || len(deleted) != 2 {
		t.Fatalf("expected soft-deleted nodes intact after blocked purge, got %+v err=%v", deleted, err)
	}

	// Clear purgeErr -> purge succeeds.
	guard.purgeErr = nil
	if err := svc.Purge(ctx, "tenant_a"); err != nil {
		t.Fatalf("Purge after clearing guard: %v", err)
	}
}
