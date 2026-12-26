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

// independentWatch wraps a conforming remote backend whose notifications may
// arrive after authoritative reads return.
type independentWatch struct{ kv.Backend }

func (independentWatch) Watch(ctx context.Context, _ string, _ int64) (<-chan kv.WatchEvent, error) {
	ch := make(chan kv.WatchEvent)
	context.AfterFunc(ctx, func() { close(ch) })
	return ch, nil
}

func TestKVTransactionSnapshotIgnoresDelayedWatch(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	defer b.Close()
	reader := openTestStore(t, independentWatch{b})
	defer reader.Close()
	writer := openTestStore(t, b)
	defer writer.Close()
	r := domainid.Realm{ID: "sales", Name: "Before", Enabled: true}
	if err := writer.CreateRealm(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ListRealms(ctx); err != nil { // first committed view
		t.Fatal(err)
	}
	r.Name = "After"
	rev, err := writer.WithPolicyTx(ctx, func(tx store.Store) error { return tx.UpdateRealm(ctx, r) })
	if err != nil {
		t.Fatal(err)
	}
	tok := domainid.OAuthAccessToken{TokenHash: "test-ref", RealmID: r.ID, AccountID: "staff", ClientID: "demo", ExpiresAt: time.Now().Add(time.Hour)}
	if err := writer.CreateOAuthAccessToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.GetOAuthAccessToken(ctx, tok.TokenHash); err != nil {
		t.Fatalf("committed token not visible: %v", err)
	}
	if err := writer.RevokeOAuthAccessToken(ctx, tok.TokenHash); err != nil {
		t.Fatal(err)
	}
	if current, err := reader.GetOAuthAccessToken(ctx, tok.TokenHash); err != nil || current.RevokedAt == nil {
		t.Fatalf("committed revocation not visible: %v", err)
	}
	got, err := reader.GetRealm(ctx, r.ID)
	if err != nil || got.Name != "After" {
		t.Fatalf("point read name=%q err=%v", got.Name, err)
	}
	listed, err := reader.ListRealms(ctx)
	if err != nil || len(listed) != 1 || listed[0].Name != "After" {
		t.Fatalf("delayed watch caused stale listing: %+v, %v", listed, err)
	}
	check := func(tx store.Store) error {
		got, err := tx.GetRealm(ctx, r.ID)
		if err != nil || got.Name != "After" {
			t.Fatalf("snapshot name=%q err=%v", got.Name, err)
		}
		gotRev, err := tx.PolicyVersion(ctx)
		if err != nil || gotRev != rev {
			t.Fatalf("snapshot revision=%d want=%d err=%v", gotRev, rev, err)
		}
		return nil
	}
	if err := reader.WithSnapshot(ctx, check); err != nil {
		t.Fatal(err)
	}
	if err := reader.WithTx(ctx, check); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.WithPolicyFence(ctx, check); err != nil {
		t.Fatal(err)
	}
}

func TestKVZeroWatchCursorRejectsPartialHistory(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	defer b.Close()
	for i := range 1025 {
		key := fmt.Sprintf("isolated/test_%d", i)
		if err := b.CommitCAS(ctx, "isolated/", map[string]int64{key: 0}, map[string][]byte{key: []byte("value")}); err != nil {
			t.Fatal(err)
		}
	}
	ch, err := b.Watch(ctx, "isolated/", 0)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("watch from origin silently exposed a compacted suffix as complete history")
		}
	default:
		t.Fatal("compacted watch cursor must close immediately")
	}
}
