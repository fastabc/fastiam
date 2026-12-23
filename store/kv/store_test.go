package kv_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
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

func TestKVWatchResumesFromPolicyRevision(t *testing.T) {
	ctx := t.Context()
	st := kv.NewStore(kv.NewMemoryBackend())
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
	// A policy change between reading the cursor and subscribing can fall
	// out of the shared history before the subscription is registered.
	if _, err := kv.NewStore(b.MemoryBackend).BumpPolicyVersion(ctx); err != nil {
		return nil, err
	}
	var v int64
	for range 1024 {
		var err error
		v, err = b.PutCAS(ctx, "other/key", []byte("busy"), v)
		if err != nil {
			return nil, err
		}
	}
	return b.MemoryBackend.Watch(ctx, prefix, cursor)
}

func TestKVWatchCatchesChangesDuringSubscription(t *testing.T) {
	ctx := t.Context()
	st := kv.NewStore(delayedWatchBackend{kv.NewMemoryBackend()})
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
	st := kv.NewStore(kv.NewMemoryBackend())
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

func TestMemoryBackendCommitCASIsAtomic(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	version, err := b.PutCAS(ctx, "p/a", []byte("a"), 0)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]int64{"p/a": version}
	changes := map[string][]byte{"p/a": nil, "p/b": []byte("b")}
	if _, err := b.PutCAS(ctx, "p/new", []byte("new"), 0); err != nil {
		t.Fatal(err)
	}
	if err := b.CommitCAS(ctx, "p/", expected, changes); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("concurrent insert: %v", err)
	}
	entries, err := b.List(ctx, "p/")
	if err != nil || len(entries) != 2 || entries[0].Key != "p/a" || entries[1].Key != "p/new" {
		t.Fatalf("conflict partially applied: %v", err)
	}
	expected["p/new"] = entries[1].Version
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := b.CommitCAS(canceled, "p/", expected, changes); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled commit: %v", err)
	}
	if err := b.CommitCAS(ctx, "p/", expected, map[string][]byte{"outside": []byte("value")}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("cross-prefix commit: %v", err)
	}
	if err := b.CommitCAS(ctx, "p/", expected, changes); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get(ctx, "p/a"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("delete: %v", err)
	}
	if got, err := b.Get(ctx, "p/b"); err != nil || string(got.Value) != "b" {
		t.Fatalf("insert: %v", err)
	}
}

func TestKVRejectsInvalidRevision(t *testing.T) {
	ctx := t.Context()
	for _, raw := range [][]byte{{1}, make([]byte, 8), {0xff, 0, 0, 0, 0, 0, 0, 0}} {
		b := kv.NewMemoryBackend()
		if _, err := b.PutCAS(ctx, "iam/meta/policy_version", raw, 0); err != nil {
			t.Fatal(err)
		}
		st := kv.NewStore(b)
		if _, err := st.PolicyVersion(ctx); err == nil {
			t.Error("malformed revision accepted")
		}
		if err := st.WithSnapshot(ctx, func(store.Store) error { return nil }); err == nil {
			t.Error("snapshot fell back to initial revision")
		}
		if _, err := st.BumpPolicyVersion(ctx); err == nil {
			t.Error("overwrote malformed revision")
		}
	}
}

func TestKVConcurrentPolicyChangeAbortsStaleWriter(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	first, second := kv.NewStore(b), kv.NewStore(b)
	rm := domainid.Realm{ID: "app", Name: "App", Enabled: true, RootScopeID: authz.RootScopeID}
	if err := first.CreateRealm(ctx, rm); err != nil {
		t.Fatal(err)
	}
	var committed int64
	_, err := first.WithPolicyTx(ctx, func(tx store.Store) error {
		observed, err := tx.GetRealm(ctx, rm.ID)
		if err != nil || !observed.Enabled {
			t.Fatalf("initial realm: %v", err)
		}
		rm.Enabled = false
		committed, err = second.WithPolicyTx(ctx, func(other store.Store) error { return other.UpdateRealm(ctx, rm) })
		if err != nil {
			return err
		}
		return tx.UpsertRole(ctx, authz.PolicyRole{ID: "stale", RealmID: rm.ID, ScopeID: authz.RootScopeID})
	})
	if !errors.Is(err, domain.ErrConflict) {
		t.Errorf("expected a revision conflict, got %v", err)
	}
	if _, err := second.GetRole(ctx, "stale"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("stale transaction published a role: %v", err)
	}
	if rev, err := first.PolicyVersion(ctx); err != nil || rev != committed {
		t.Errorf("revision=%d err=%v, want %d", rev, err, committed)
	}
}

func TestKVPreservesNestedNamespace(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	outer := kv.NewStore(b)
	inner := kv.NewStore(b, kv.WithPrefix("iam/tenant"))
	if err := inner.CreateRealm(ctx, domainid.Realm{ID: "inner"}); err != nil {
		t.Fatal(err)
	}
	if err := outer.CreateRealm(ctx, domainid.Realm{ID: "outer"}); err != nil {
		t.Fatal(err)
	}
	if _, err := inner.GetRealm(ctx, "inner"); err != nil {
		t.Fatalf("nested namespace changed by outer write: %v", err)
	}
}
