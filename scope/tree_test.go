package scope_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

func TestScopeServiceSchemaMoveUpdateAndPurge(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	svc := scope.NewService(st, authz.EnterpriseScopeSchema())

	root, err := svc.EnsureRoot(ctx, "Root")
	if err != nil || root.ID != authz.RootScopeID {
		t.Fatalf("EnsureRoot: %+v err=%v", root, err)
	}
	// Invalid child under platform ("project" cannot sit directly under platform in EnterpriseSchema)
	if _, err := svc.CreateNode(ctx, authz.ScopeNode{ID: "bad_prj", ParentID: authz.RootScopeID, Kind: "project", Slug: "bad", Name: "Bad"}); !errors.Is(err, authz.ErrInvalidScopeKind) {
		t.Fatalf("expected ErrInvalidScopeKind, got %v", err)
	}

	org, err := svc.CreateNode(ctx, authz.ScopeNode{ID: "org_1", ParentID: authz.RootScopeID, Kind: "org", Slug: "acme", Name: "Acme"})
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	f1, err := svc.CreateNode(ctx, authz.ScopeNode{ID: "fld_1", ParentID: org.ID, Kind: "folder", Slug: "eng", Name: "Engineering"})
	if err != nil {
		t.Fatalf("create fld_1: %v", err)
	}
	f2, err := svc.CreateNode(ctx, authz.ScopeNode{ID: "fld_2", ParentID: f1.ID, Kind: "folder", Slug: "platform", Name: "Platform"})
	if err != nil {
		t.Fatalf("create fld_2: %v", err)
	}
	prj, err := svc.CreateNode(ctx, authz.ScopeNode{ID: "prj_1", ParentID: f2.ID, Kind: "project", Slug: "core", Name: "Core"})
	if err != nil || prj.Depth != 4 || prj.Path != "/root/org_1/fld_1/fld_2/prj_1" {
		t.Fatalf("create prj: %+v err=%v", prj, err)
	}

	// UpdateNode updates metadata without breaking path/depth.
	upd, err := svc.UpdateNode(ctx, authz.ScopeNode{ID: prj.ID, Name: "Core v2", Boundary: []string{"orders:items.read"}, OwnerID: "acc_1", Attributes: map[string]string{"env": "prod"}})
	if err != nil || upd.Name != "Core v2" || upd.Path != prj.Path || upd.Attributes["env"] != "prod" {
		t.Fatalf("UpdateNode: %+v err=%v", upd, err)
	}

	// MoveSubtree cycle rejected
	if _, err := svc.MoveSubtree(ctx, f1.ID, prj.ID); !errors.Is(err, authz.ErrScopeCycle) {
		t.Fatalf("expected ErrScopeCycle, got %v", err)
	}
	// MoveSubtree root rejected
	if _, err := svc.MoveSubtree(ctx, authz.RootScopeID, org.ID); !errors.Is(err, authz.ErrRootImmutable) {
		t.Fatalf("expected ErrRootImmutable, got %v", err)
	}

	// Move f2 directly under org
	moved, err := svc.MoveSubtree(ctx, f2.ID, org.ID)
	if err != nil || moved.Path != "/root/org_1/fld_2" || moved.Depth != 2 {
		t.Fatalf("MoveSubtree: %+v err=%v", moved, err)
	}

	// SoftDelete -> Restore -> SoftDelete -> Purge
	if err := svc.SoftDelete(ctx, authz.RootScopeID); !errors.Is(err, authz.ErrRootImmutable) {
		t.Fatalf("root soft delete expected ErrRootImmutable, got %v", err)
	}
	if err := svc.SoftDelete(ctx, f2.ID); err != nil {
		t.Fatalf("SoftDelete: %v", err)
	}
	if err := svc.Restore(ctx, f2.ID); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if err := svc.SoftDelete(ctx, f2.ID); err != nil {
		t.Fatalf("SoftDelete(2): %v", err)
	}
	if err := svc.Purge(ctx, f2.ID); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if _, err := st.GetScopeNode(ctx, prj.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("purged descendant expected ErrNotFound, got %v", err)
	}
}

func TestStandardAndUnrestrictedSchemas(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	standard := scope.NewService(st, authz.StandardScopeSchema())
	_, _ = standard.EnsureRoot(ctx, "Root")
	if _, err := standard.CreateNode(ctx, authz.ScopeNode{ID: "tenant_1", ParentID: authz.RootScopeID, Kind: "tenant", Slug: "tenant1", Name: "Tenant 1"}); err != nil {
		t.Fatalf("standard tenant create failed: %v", err)
	}
	if _, err := standard.CreateNode(ctx, authz.ScopeNode{ID: "tenant_sub", ParentID: "tenant_1", Kind: "tenant", Slug: "sub", Name: "Sub"}); !errors.Is(err, authz.ErrInvalidScopeKind) {
		t.Fatalf("standard nested tenant expected ErrInvalidScopeKind, got %v", err)
	}

	unr := scope.NewService(memory.New(), authz.UnrestrictedScopeSchema())
	_, _ = unr.EnsureRoot(ctx, "Root")
	if _, err := unr.CreateNode(ctx, authz.ScopeNode{ID: "any_1", ParentID: authz.RootScopeID, Kind: "custom_thing", Slug: "c1", Name: "C1"}); err != nil {
		t.Fatalf("unrestricted create failed: %v", err)
	}
	for _, kind := range []authz.ScopeKind{"", " padded "} {
		if _, err := unr.CreateNode(ctx, authz.ScopeNode{ID: "invalid_kind", Kind: kind, Slug: "invalid"}); !errors.Is(err, authz.ErrInvalidScopeKind) {
			t.Fatalf("unrestricted schema accepted noncanonical kind %q: %v", kind, err)
		}
	}
}

func TestCreateNodeCustomIDAndPath(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	svc := scope.NewService(st, authz.EnterpriseScopeSchema())
	if _, err := svc.EnsureRoot(ctx, "Root"); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}

	// 1. Custom ID sets matching materialized path.
	acme, err := svc.CreateNode(ctx, authz.ScopeNode{
		ID:       "org_acme",
		ParentID: authz.RootScopeID,
		Kind:     "org",
		Slug:     "acme",
		Name:     "Acme Corp",
	})
	if err != nil || acme.ID != "org_acme" || acme.Path != "/root/org_acme" {
		t.Fatalf("custom id create: got %+v err=%v", acme, err)
	}

	// 2. Custom Path without ID derives ID from final segment.
	beta, err := svc.CreateNode(ctx, authz.ScopeNode{
		Path:     "/root/org_beta",
		ParentID: authz.RootScopeID,
		Kind:     "org",
		Slug:     "beta",
		Name:     "Beta Corp",
	})
	if err != nil || beta.ID != "org_beta" || beta.Path != "/root/org_beta" {
		t.Fatalf("custom path create: got %+v err=%v", beta, err)
	}

	// 3. Matching ID + Path succeeds (including nested child).
	gamma, err := svc.CreateNode(ctx, authz.ScopeNode{
		ID:       "proj-gamma",
		Path:     "/root/org_acme/proj-gamma",
		ParentID: acme.ID,
		Kind:     "project",
		Slug:     "gamma",
		Name:     "Gamma",
	})
	if err != nil || gamma.ID != "proj-gamma" || gamma.Path != "/root/org_acme/proj-gamma" {
		t.Fatalf("matching id+path create: got %+v err=%v", gamma, err)
	}

	// 4. Mismatched ID + Path rejected.
	if _, err := svc.CreateNode(ctx, authz.ScopeNode{
		ID:       "org_one",
		Path:     "/root/org_two",
		ParentID: authz.RootScopeID,
		Kind:     "org",
		Slug:     "one",
		Name:     "One",
	}); !errors.Is(err, authz.ErrInvalidScopePath) {
		t.Fatalf("mismatched id+path expected ErrInvalidScopePath, got %v", err)
	}

	// 5. Wrong parent prefix or multi-segment path rejected.
	for _, badPath := range []string{"/other/org_x", "/root/a/b", "/root/", "org_x"} {
		if _, err := svc.CreateNode(ctx, authz.ScopeNode{
			Path:     badPath,
			ParentID: authz.RootScopeID,
			Kind:     "org",
			Slug:     "badp",
			Name:     "Bad Path",
		}); !errors.Is(err, authz.ErrInvalidScopePath) {
			t.Fatalf("path %q expected ErrInvalidScopePath, got %v", badPath, err)
		}
	}

	// 6. Invalid IDs rejected.
	for _, badID := range []string{"org/bad", "bad space", "../x", "root", "-leading", strings.Repeat("a", 65)} {
		if _, err := svc.CreateNode(ctx, authz.ScopeNode{
			ID:       badID,
			ParentID: authz.RootScopeID,
			Kind:     "org",
			Slug:     "badi",
			Name:     "Bad ID",
		}); !errors.Is(err, authz.ErrInvalidScopeID) {
			t.Fatalf("id %q expected ErrInvalidScopeID, got %v", badID, err)
		}
	}
}

func TestServiceOwnsSchemaAndNormalizesBoundaries(t *testing.T) {
	ctx := t.Context()
	schema := authz.EnterpriseScopeSchema()
	svc := scope.NewService(memory.New(), schema)
	schema.AllowedChildren["platform"][0] = "project"
	delete(svc.Schema().AllowedChildren, "platform")
	if _, err := svc.EnsureRoot(ctx, "Root"); err != nil {
		t.Fatal(err)
	}
	node := authz.ScopeNode{ID: "org", ParentID: authz.RootScopeID, Kind: "org", Slug: "org", Name: "Org", Boundary: []string{"invalid"}}
	if _, err := svc.CreateNode(ctx, node); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("creating malformed boundary: got %v", err)
	}
	node.Boundary = []string{" orders:items.read "}
	got, err := svc.CreateNode(ctx, node)
	if err != nil || len(got.Boundary) != 1 || got.Boundary[0] != "orders:items.read" {
		t.Fatalf("original schema / canonical create boundary: got %#v, err %v", got.Boundary, err)
	}
}

func TestMoveSubtreeBlocksRealmAnchorAndCrossBoundary(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	schema := authz.ScopeSchema{
		Name: "multi-org", MaxDepth: authz.MaxScopeDepth,
		AllowedChildren: map[string][]string{
			"platform": {"org"},
			"org":      {"org", "folder"},
			"folder":   {"folder"},
		},
	}
	svc := scope.NewService(st, schema)
	if _, err := svc.EnsureRoot(ctx, "Root"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []authz.ScopeNode{
		{ID: "org_a", ParentID: authz.RootScopeID, Kind: "org", Slug: "a", Name: "Org A"},
		{ID: "org_b", ParentID: authz.RootScopeID, Kind: "org", Slug: "b", Name: "Org B"},
		{ID: "org_a_sub", ParentID: "org_a", Kind: "folder", Slug: "wa", Name: "Folder A"},
		{ID: "org_b_sub", ParentID: "org_b", Kind: "folder", Slug: "wb", Name: "Folder B"},
	} {
		if _, err := svc.CreateNode(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "realm_a", RootScopeID: "org_a", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "realm_b", RootScopeID: "org_b", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// Attempting to move realm_a's anchor under org_b must fail.
	if _, err := svc.MoveSubtree(ctx, "org_a", "org_b"); !errors.Is(err, storage.ErrScopeAnchoredRealm) {
		t.Fatalf("move anchored realm root: got %v, want ErrScopeAnchoredRealm", err)
	}
	// Attempting to move a child node across realm boundaries must fail.
	if _, err := svc.MoveSubtree(ctx, "org_a_sub", "org_b"); !errors.Is(err, storage.ErrScopeAnchoredRealm) {
		t.Fatalf("move across realm boundary: got %v, want ErrScopeAnchoredRealm", err)
	}
}
