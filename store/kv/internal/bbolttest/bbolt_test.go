package bbolttest

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastiam/coord/coordtest"
	"github.com/fastabc/fastiam/coord/objstorecoord"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastiam/store/storetest"
	"github.com/fastabc/fastkit/objstore"
	fkbolt "github.com/fastabc/fastkit/objstore/bbolt"
)

func openBBolt(t *testing.T) *fkbolt.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bbolt")
	st, err := fkbolt.Open(dir, fkbolt.Options{})
	if err != nil {
		t.Fatalf("bbolt.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestBBoltStoreConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store {
		t.Helper()
		os := openBBolt(t)
		backend, err := kv.NewObjectStoreBackend(os, kv.ObjectStoreConfig{Scope: "fastiam-test"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = backend.Close() })
		st, err := kv.Open(backend)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	})
}

func TestBBoltCoordConformance(t *testing.T) {
	coordtest.Run(t, func(t *testing.T) coord.Coordinator {
		t.Helper()
		os := openBBolt(t)
		c, err := objstorecoord.New(os, objstorecoord.Config{Scope: "fastiam-coord-test"})
		if err != nil {
			t.Fatal(err)
		}
		return c
	})
}

func TestBBoltKeysOnlyAndWatchFromReconnect(t *testing.T) {
	ctx := t.Context()
	os := openBBolt(t)
	backend, err := kv.NewObjectStoreBackend(os, kv.ObjectStoreConfig{Scope: "fastiam-watch-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	st, err := kv.Open(backend)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Verify KeysOnly listing skips payload reads cleanly.
	key := objstore.Key{Scope: "fastiam-watch-test", Kind: kv.DefaultObjStoreKind, Name: "iam/probe"}
	rev, err := os.Apply(ctx, []objstore.Change{{Object: objstore.Object{Key: key, Data: []byte("secret-payload")}, Unconditional: true}})
	if err != nil {
		t.Fatal(err)
	}
	r := objstore.Range{Scope: "fastiam-watch-test", Kind: kv.DefaultObjStoreKind, NamePrefix: "iam/", KeysOnly: true}
	view, err := os.View(ctx, []objstore.Range{r})
	if err != nil {
		t.Fatal(err)
	}
	items := view.Objects[r]
	if len(items) != 1 || items[0].Revision != rev || len(items[0].Data) != 0 {
		t.Fatalf("KeysOnly View unexpected items: %+v (rev=%d)", items, rev)
	}

	// Two independent clients share one backing store. A policy watch emits
	// policy versions (not bbolt envelope revisions), and a reconnect must
	// catch up even when a mutation happened during the disconnected interval.
	writer, err := kv.Open(backend)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	initial, err := st.PolicyVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch, err := st.WatchRevisions(watchCtx, initial)
	if err != nil {
		t.Fatal(err)
	}
	added, err := writer.WithPolicyTx(ctx, func(tx store.Store) error {
		return tx.UpsertRole(ctx, authz.PolicyRole{ID: "review-role", Name: "Review", ScopeID: authz.RootScopeID})
	})
	if err != nil {
		t.Fatal(err)
	}
	expectRev := func(ch <-chan int64, want int64) {
		t.Helper()
		select {
		case got, ok := <-ch:
			if !ok || got != want {
				t.Fatalf("watch receipt (%d, %v), want %d", got, ok, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for policy revision %d", want)
		}
	}
	expectRev(ch, added)
	if _, err := st.GetRole(ctx, "review-role"); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("unexpected policy update before delete")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch did not close after cancel")
	}
	deleted, err := writer.WithPolicyTx(ctx, func(tx store.Store) error {
		return tx.DeleteRole(ctx, "review-role")
	})
	if err != nil || deleted <= added {
		t.Fatalf("delete returned (%d, %v), previous %d", deleted, err, added)
	}
	resumed, err := st.WatchRevisions(ctx, added)
	if err != nil {
		t.Fatal(err)
	}
	expectRev(resumed, deleted)
	err = st.WithSnapshot(ctx, func(tx store.Store) error {
		current, err := tx.PolicyVersion(ctx)
		if err != nil || current != deleted {
			t.Fatalf("snapshot version (%d, %v), want %d", current, err, deleted)
		}
		_, err = tx.GetRole(ctx, "review-role")
		if !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("deleted role is not absent: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
