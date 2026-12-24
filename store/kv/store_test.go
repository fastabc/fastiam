package kv_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastiam/store/storetest"
)

func TestKVStoreConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store {
		st := kv.NewStore(kv.NewMemoryBackend())
		t.Cleanup(func() { _ = st.Close() })
		return st
	})
}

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
	st := kv.NewStore(kv.NewMemoryBackend())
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
		if _, err := kv.NewStore(b.MemoryBackend).BumpPolicyVersion(ctx); err != nil {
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
	st := kv.NewStore(delayedWatchBackend{kv.NewMemoryBackend()})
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
	st := kv.NewStore(kv.NewMemoryBackend())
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

func TestMemoryBackendCommitCASIsAtomicAndKeySetScoped(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	if err := b.CommitCAS(ctx, "p/", map[string]int64{"p/a": 0}, map[string][]byte{"p/a": []byte("a")}); err != nil {
		t.Fatal(err)
	}
	aEntry, err := b.Get(ctx, "p/a")
	if err != nil {
		t.Fatal(err)
	}
	// Concurrent write to an unrelated key must NOT conflict with key-set CAS on p/a and p/b.
	if err := b.CommitCAS(ctx, "p/", map[string]int64{"p/unrelated": 0}, map[string][]byte{"p/unrelated": []byte("u")}); err != nil {
		t.Fatal(err)
	}
	// Stale version on p/a MUST fail with ErrConflict without mutating p/b.
	if err := b.CommitCAS(ctx, "p/", map[string]int64{"p/a": aEntry.Version + 99, "p/b": 0}, map[string][]byte{"p/a": nil, "p/b": []byte("b")}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("stale version: got %v want ErrConflict", err)
	}
	if _, err := b.Get(ctx, "p/b"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("conflict partially applied p/b: %v", err)
	}

	expected := map[string]int64{"p/a": aEntry.Version, "p/b": 0}
	changes := map[string][]byte{"p/a": nil, "p/b": []byte("b")}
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
		t.Fatalf("delete p/a: %v", err)
	}
	if got, err := b.Get(ctx, "p/b"); err != nil || string(got.Value) != "b" {
		t.Fatalf("insert p/b: %v", err)
	}
}

func TestKVRejectsInvalidRevision(t *testing.T) {
	ctx := t.Context()
	for _, raw := range [][]byte{{1}, make([]byte, 8), {0xff, 0, 0, 0, 0, 0, 0, 0}} {
		b := kv.NewMemoryBackend()
		if err := b.CommitCAS(ctx, "iam/", map[string]int64{"iam/meta/policy_version": 0}, map[string][]byte{"iam/meta/policy_version": raw}); err != nil {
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
		_ = st.Close()
	}
}

func TestKVConcurrentPolicyChangeAbortsStaleWriter(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	first, second := kv.NewStore(b), kv.NewStore(b)
	defer first.Close()
	defer second.Close()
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

func TestKVPreservesAndIsolatesNestedNamespacesConcurrently(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	outer, err := kv.Open(b, kv.WithPrefix("app"))
	if err != nil {
		t.Fatal(err)
	}
	defer outer.Close()
	inner, err := kv.Open(b, kv.WithPrefix("app/iam"))
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()

	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for i := range 20 {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			_, err := outer.WithPolicyTx(ctx, func(tx store.Store) error {
				return tx.UpsertRole(ctx, authz.PolicyRole{ID: fmt.Sprintf("outer_%d", idx), ScopeID: authz.RootScopeID, Name: "O"})
			})
			if err != nil {
				errCh <- fmt.Errorf("outer %d: %w", idx, err)
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			_, err := inner.WithPolicyTx(ctx, func(tx store.Store) error {
				return tx.UpsertRole(ctx, authz.PolicyRole{ID: fmt.Sprintf("inner_%d", idx), ScopeID: authz.RootScopeID, Name: "I"})
			})
			if err != nil {
				errCh <- fmt.Errorf("inner %d: %w", idx, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if roles, err := outer.ListRoles(ctx, store.RoleFilter{}); err != nil || len(roles) != 20 {
		t.Fatalf("outer roles = %d err=%v, want 20", len(roles), err)
	}
	if roles, err := inner.ListRoles(ctx, store.RoleFilter{}); err != nil || len(roles) != 20 {
		t.Fatalf("inner roles = %d err=%v, want 20", len(roles), err)
	}
}

func TestKVPrefixValidationAndOpen(t *testing.T) {
	b := kv.NewMemoryBackend()
	if _, err := kv.Open(nil); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("nil backend = %v, want ErrInvalid", err)
	}
	for _, tc := range []struct {
		in, want string
	}{
		{"", "iam/"},
		{"app", "app/"},
		{"prod/app-a/iam", "prod/app-a/iam/"},
		{"prod/app_a/iam/", "prod/app_a/iam/"},
	} {
		got, err := kv.ValidatePrefix(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ValidatePrefix(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"/leading",
		"a//b",
		"a/../b",
		"..",
		".",
		"has space",
		"has\tcontrol",
		" trailing ",
		strings.Repeat("a", 129),
	} {
		if _, err := kv.Open(b, kv.WithPrefix(bad)); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("Open(prefix=%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

type countingBackend struct {
	kv.Backend
	lists atomic.Int64
	gets  atomic.Int64
}

func (c *countingBackend) List(ctx context.Context, prefix string) ([]kv.Entry, error) {
	c.lists.Add(1)
	return c.Backend.List(ctx, prefix)
}

func (c *countingBackend) Get(ctx context.Context, key string) (kv.Entry, error) {
	c.gets.Add(1)
	return c.Backend.Get(ctx, key)
}

func TestKVHotPathO1WithTenThousandAudits(t *testing.T) {
	ctx := t.Context()
	cb := &countingBackend{Backend: kv.NewMemoryBackend()}
	st, err := kv.Open(cb)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "app", Name: "App", Enabled: true, RootScopeID: authz.RootScopeID}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, domainid.Account{ID: "alice", RealmID: "app", Email: "alice@example.test", Kind: domainid.AccountKindHuman}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, domainid.Session{ID: "s1", RealmID: "app", AccountID: "alice", TokenHash: "tok_hash_hot", ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// Populate 10,000 historical audit records directly via O(1) AppendAudit.
	cb.lists.Store(0)
	for i := range 10_000 {
		if err := st.AppendAudit(ctx, domainaudit.Event{
			ID: fmt.Sprintf("aud_%05d", i), OccurredAt: now.Add(-time.Duration(i) * time.Second),
			RealmID: "app", ActorID: "alice", ScopeID: authz.RootScopeID, Action: "iam.test", Result: domainaudit.OutcomeSuccess,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if lists := cb.lists.Load(); lists != 0 {
		t.Fatalf("10k AppendAudit triggered %d full List calls, want 0", lists)
	}

	cb.lists.Store(0)
	cb.gets.Store(0)
	sess, err := st.GetSessionByTokenHash(ctx, "tok_hash_hot")
	if err != nil || sess.ID != "s1" {
		t.Fatalf("GetSessionByTokenHash: %+v err=%v", sess, err)
	}
	if lists := cb.lists.Load(); lists != 0 {
		t.Fatalf("GetSessionByTokenHash triggered %d List calls, want 0", lists)
	}
	if gets := cb.gets.Load(); gets != 2 {
		t.Fatalf("GetSessionByTokenHash gets = %d, want 2 (idx + session)", gets)
	}

	cb.lists.Store(0)
	if err := st.TouchSession(ctx, "s1", now.Add(10*time.Minute), now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if lists := cb.lists.Load(); lists != 0 {
		t.Fatalf("TouchSession triggered %d List calls, want 0", lists)
	}
}

func TestKVReadOnlySnapshotRejectsWrites(t *testing.T) {
	ctx := t.Context()
	st := kv.NewStore(kv.NewMemoryBackend())
	defer st.Close()
	err := st.WithSnapshot(ctx, func(tx store.Store) error {
		if err := tx.CreateRealm(ctx, domainid.Realm{ID: "blocked"}); !errors.Is(err, store.ErrReadOnlySnapshot) {
			t.Fatalf("CreateRealm in snapshot = %v, want ErrReadOnlySnapshot", err)
		}
		if err := tx.WithTx(ctx, func(store.Store) error { return nil }); !errors.Is(err, store.ErrReadOnlySnapshot) {
			t.Fatalf("WithTx in snapshot = %v, want ErrReadOnlySnapshot", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
