package bbolttest

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastiam/coord/coordtest"
	"github.com/fastabc/fastiam/coord/objstorecoord"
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

	// Verify WatchRevisions receives subsequent bumps after an initial WatchFrom cursor.
	ch, err := st.WatchRevisions(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.WithPolicyTx(ctx, func(store.Store) error { return nil }); err != nil {
		t.Fatal(err)
	}
	select {
	case gotRev := <-ch:
		if gotRev <= 0 {
			t.Fatalf("WatchRevisions emitted invalid rev %d", gotRev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WatchRevisions bump")
	}
}
