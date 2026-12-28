package kv_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastiam/store/memory"
)

func TestQueuedStoreWriterHonorsContext(t *testing.T) {
	for _, tc := range []struct {
		name     string
		newStore func(*testing.T) store.Store
	}{
		{"memory", func(*testing.T) store.Store { return memory.New() }},
		{"kv", func(t *testing.T) store.Store {
			b := kv.NewMemoryBackend()
			t.Cleanup(func() { _ = b.Close() })
			st := openTestStore(t, b)
			t.Cleanup(func() { _ = st.Close() })
			return st
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			st := tc.newStore(t)
			entered, release, ownerDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			go func() {
				ownerDone <- st.WithTx(ctx, func(store.Store) error {
					close(entered)
					<-release
					return nil
				})
			}()
			defer func() {
				close(release)
				if err := <-ownerDone; err != nil {
					t.Error(err)
				}
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("first writer never acquired lock")
			}
			queuedCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				result <- st.WithTx(queuedCtx, func(store.Store) error {
					return errors.New("canceled writer callback executed")
				})
			}()
			select {
			case err := <-result:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("queued writer: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("canceled writer waited for first transaction to finish")
			}
		})
	}
}

func TestRevisionWatchAfterUnrelatedCompaction(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	defer b.Close()
	st := openTestStore(t, b)
	defer st.Close()
	prev, err := st.BumpPolicyVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Compact the policy key's old event without changing its current value.
	for range 1025 {
		if err := b.CommitCAS(ctx, "other/", nil, map[string][]byte{"other/record": {1}}); err != nil {
			t.Fatal(err)
		}
	}
	ch, err := st.WatchRevisions(ctx, prev)
	if err != nil {
		t.Fatal(err)
	}
	next, err := st.BumpPolicyVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got, ok := <-ch:
		if !ok || got != next {
			t.Fatalf("after compaction got (%d, %v), want revision %d", got, ok, next)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missed policy revision after unrelated compaction")
	}
}

func TestMemoryWatchRespectsCursorAndClose(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	t.Cleanup(func() { _ = b.Close() })
	events, err := b.Watch(ctx, "p/", 2)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := b.CommitCAS(ctx, "p/", nil, map[string][]byte{"p/item": {byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case ev, ok := <-events:
		if !ok || ev.Entry.Version != 3 {
			t.Fatalf("watch returned revision %d, must be after cursor 2", ev.Entry.Version)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watch missed revision 3")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case _, ok := <-events:
		if ok {
			t.Fatal("watch remained open")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not close")
	}
	if err := b.CommitCAS(ctx, "p/", nil, map[string][]byte{"p/unexpected": {1}}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("closed backend write returned %v", err)
	}
}
