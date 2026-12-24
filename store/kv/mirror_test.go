package kv_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/kv"
)

func TestKVStoreWatchRevisions(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, err := kv.Open(kv.NewMemoryBackend(), kv.WithPrefix("mesh/iam"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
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

func TestKVWatchResumesFromPolicyRevision(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t, kv.NewMemoryBackend())
	defer st.Close()
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "app"}); err != nil {
		t.Fatal(err)
	}
	rev, err := st.BumpPolicyVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := st.WatchRevisions(ctx, rev)
	if err != nil {
		t.Fatal(err)
	}
	next, err := st.BumpPolicyVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ch:
		if got != next {
			t.Fatalf("watch resumed after %d with %d, want %d", rev, got, next)
		}
	case <-time.After(time.Second):
		t.Fatal("missing policy revision")
	}
}

type delayedWatchBackend struct{ *kv.MemoryBackend }

func (b delayedWatchBackend) Watch(ctx context.Context, prefix string, cursor int64) (<-chan kv.WatchEvent, error) {
	if prefix == "iam/meta/policy_version" {
		// A policy change between reading the cursor and subscribing can fall
		// out of the shared history before the subscription is registered.
		st, err := kv.Open(b.MemoryBackend)
		if err != nil {
			return nil, err
		}
		defer st.Close()
		if _, err := st.BumpPolicyVersion(ctx); err != nil {
			return nil, err
		}
		for i := range 1025 {
			k := fmt.Sprintf("other/key_%d", i)
			if err := b.CommitCAS(ctx, "other/", map[string]int64{k: 0}, map[string][]byte{k: []byte("busy")}); err != nil {
				return nil, err
			}
		}
	}
	return b.MemoryBackend.Watch(ctx, prefix, cursor)
}

func TestKVWatchCatchesChangesDuringSubscription(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t, delayedWatchBackend{kv.NewMemoryBackend()})
	defer st.Close()
	prev, err := st.BumpPolicyVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := st.WatchRevisions(ctx, prev)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case rev := <-ch:
		if rev != prev+1 {
			t.Fatalf("got %d, want %d", rev, prev+1)
		}
	case <-time.After(time.Second):
		t.Fatal("missed revision while subscribing")
	}
}

func TestKVSlowWatcherCanResume(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t, kv.NewMemoryBackend())
	defer st.Close()
	ch, err := st.WatchRevisions(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	var latest int64
	for range 128 {
		latest, err = st.BumpPolicyVersion(ctx)
		if err != nil {
			t.Fatal(err)
		}
	}
	timeout := time.After(time.Second)
	var last int64
	for last < latest {
		select {
		case rev, ok := <-ch:
			if !ok {
				ch, err = st.WatchRevisions(ctx, last)
				if err != nil {
					t.Fatal(err)
				}
				continue
			}
			if rev <= last {
				t.Fatalf("watch moved from %d to %d", last, rev)
			}
			last = rev
		case <-timeout:
			t.Fatalf("watch stalled at %d of %d without closing", last, latest)
		}
	}
}
