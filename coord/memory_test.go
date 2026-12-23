package coord

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMemorySingleUseAndAtomicLimit(t *testing.T) {
	ctx := context.Background()
	m := NewMemory(3)
	t.Cleanup(func() { _ = m.Close() })
	val := []byte("fixture")
	if err := m.Set(ctx, "test", "one", val, time.Minute); err != nil {
		t.Fatal(err)
	}
	val[0] = 'X'
	var consumed, acquired atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Go(func() {
			b, ok, err := m.GetAndDelete(ctx, "test", "one")
			if err != nil {
				t.Error(err)
			}
			if ok {
				if string(b) != "fixture" {
					t.Errorf("unexpected value %s", b)
				}
				consumed.Add(1)
			}
			allowed, _, err := m.Take(ctx, "fixture", 3, time.Minute)
			if err != nil {
				t.Error(err)
			}
			if allowed {
				acquired.Add(1)
			}
		})
	}
	wg.Wait()
	if consumed.Load() != 1 || acquired.Load() != 3 {
		t.Fatalf("consumed %d, acquired %d", consumed.Load(), acquired.Load())
	}
}

func TestMemoryRevisionCoalescesAndCapacityExpires(t *testing.T) {
	ctx := context.Background()
	m := NewMemory(1)
	now := time.Now()
	m.now = func() time.Time { return now }
	sub, err := m.SubscribeRevisions(ctx, PolicyRevision)
	if err != nil {
		t.Fatal(err)
	}
	for _, rev := range []int64{1, 4, 3, 5} {
		if err := m.PublishRevision(ctx, PolicyRevision, rev); err != nil {
			t.Fatal(err)
		}
	}
	if rev := <-sub; rev != 5 {
		t.Fatalf("revision %d", rev)
	}
	if err := m.Set(ctx, "test", "one", nil, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(ctx, "test", "two", nil, time.Second); !errors.Is(err, ErrCapacity) {
		t.Fatalf("capacity: %v", err)
	}
	now = now.Add(time.Second)
	if err := m.Set(ctx, "test", "two", nil, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := m.GetAndDelete(ctx, "test", "one"); err != nil || ok {
		t.Fatalf("expired key returned: %v, %v", ok, err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := <-sub; ok {
		t.Fatal("subscriber left open")
	}
	if err := m.PublishRevision(ctx, PolicyRevision, 6); !errors.Is(err, ErrClosed) {
		t.Fatalf("publish after close: %v", err)
	}
}

func TestMemoryTakeResetsOnLimitOrWindowChange(t *testing.T) {
	ctx := t.Context()
	m := NewMemory(8)
	defer m.Close()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	if allowed, _, err := m.Take(ctx, "login:ip1", 1, time.Minute); err != nil || !allowed {
		t.Fatalf("first take: %v %v", allowed, err)
	}
	if allowed, _, err := m.Take(ctx, "login:ip1", 1, time.Minute); err != nil || allowed {
		t.Fatalf("second take should deny: %v %v", allowed, err)
	}
	if allowed, _, err := m.Take(ctx, "login:ip1", 2, time.Minute); err != nil || !allowed {
		t.Fatalf("limit update reset failed: %v %v", allowed, err)
	}
	if allowed, _, err := m.Take(ctx, "login:ip1", 2, 2*time.Minute); err != nil || !allowed {
		t.Fatalf("window update reset failed: %v %v", allowed, err)
	}
}
