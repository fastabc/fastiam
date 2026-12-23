package kv_test

import (
	"context"
	"testing"
	"time"

	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastiam/store/storetest"
)

func TestKVStoreConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store {
		return kv.NewStore(kv.NewMemoryBackend())
	})
}

func TestKVStoreWatchRevisions(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := kv.NewStore(kv.NewMemoryBackend(), kv.WithPrefix("mesh/iam"))
	ch, err := st.WatchRevisions(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := st.WithPolicyTx(ctx, func(store.Store) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ch:
		if got != rev {
			t.Fatalf("watch got revision %d, want %d", got, rev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for policy revision watch event")
	}
}
