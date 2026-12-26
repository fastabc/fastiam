package kv_test

import (
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastiam/store/storetest"
	"testing"
)

// This wrapper deliberately takes the authoritative backend paths rather
// than MemoryBackend's concrete-type mirror fast path.
type authoritativeBackend struct{ kv.Backend }

func TestAuthoritativeBackendConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store {
		backend := kv.NewMemoryBackend()
		st, err := kv.Open(authoritativeBackend{backend})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close(); _ = backend.Close() })
		return st
	})
}

func TestAuthoritativeSnapshotPreservesPersistedPlatformRoot(t *testing.T) {
	ctx := t.Context()
	backend := kv.NewMemoryBackend()
	defer backend.Close()
	first, err := kv.Open(authoritativeBackend{backend})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if err := first.CreateRealm(ctx, identity.Realm{ID: "app", Name: "Application", Enabled: true, RootScopeID: authz.RootScopeID}); err != nil {
		t.Fatal(err)
	}
	original, err := first.GetScopeNode(ctx, authz.RootScopeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.CreateScopeNode(ctx, authz.ScopeNode{ID: "child", ParentID: authz.RootScopeID, Kind: "tenant", Name: "Child", Slug: "child"}); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Get(ctx, first.Prefix()+"scopes/root"); err != nil {
		t.Fatalf("platform root was not persisted: %v", err)
	}
	reopened, err := kv.Open(authoritativeBackend{backend})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	err = reopened.WithSnapshot(ctx, func(tx store.Store) error {
		root, err := tx.GetScopeNode(ctx, authz.RootScopeID)
		if err != nil {
			return err
		}
		if !root.CreatedAt.Equal(original.CreatedAt) {
			t.Errorf("root created time changed across snapshots")
		}
		child, err := tx.GetScopeNode(ctx, "child")
		if err == nil && child.ParentID != root.ID {
			t.Errorf("scope parent changed")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
