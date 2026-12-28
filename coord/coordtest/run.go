// Package coordtest provides a shared conformance test suite for coord.Coordinator backends.
package coordtest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/coord"
)

// Run exercises EphemeralStore, Limiter (including hot config updates),
// RevisionBroadcaster, and Close lifecycle on any coord.Coordinator backend.
func Run(t *testing.T, newCoord func(t *testing.T) coord.Coordinator) {
	t.Helper()

	t.Run("EphemeralSingleUseAndValidation", func(t *testing.T) {
		ctx := t.Context()
		c := newCoord(t)
		eph := c.Ephemeral()

		if err := eph.Set(ctx, "", "k", []byte("v"), time.Minute); !errors.Is(err, coord.ErrInvalidInput) {
			t.Fatalf("empty ns = %v, want ErrInvalidInput", err)
		}
		if err := eph.Set(ctx, "ns", "bad\x00key", []byte("v"), time.Minute); !errors.Is(err, coord.ErrInvalidInput) {
			t.Fatalf("invalid key = %v, want ErrInvalidInput", err)
		}
		if err := eph.Set(ctx, "ns", "k", make([]byte, coord.MaxValueBytes+1), time.Minute); !errors.Is(err, coord.ErrInvalidInput) {
			t.Fatalf("oversized value = %v, want ErrInvalidInput", err)
		}
		if err := eph.Set(ctx, "ns", "k", []byte("v"), 0); !errors.Is(err, coord.ErrInvalidInput) {
			t.Fatalf("zero ttl = %v, want ErrInvalidInput", err)
		}

		val := []byte("single-use-secret")
		if err := eph.Set(ctx, "ns", "one", val, time.Minute); err != nil {
			t.Fatalf("Set: %v", err)
		}
		val[0] = 'X'

		var consumed atomic.Int32
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				b, ok, err := eph.GetAndDelete(ctx, "ns", "one")
				if err != nil {
					t.Errorf("GetAndDelete: %v", err)
					return
				}
				if ok {
					if string(b) != "single-use-secret" {
						t.Errorf("got %q, want single-use-secret", b)
					}
					consumed.Add(1)
				}
			})
		}
		wg.Wait()
		if consumed.Load() != 1 {
			t.Fatalf("consumed = %d, want 1", consumed.Load())
		}
	})

	t.Run("LimiterAtomicAndConfigReset", func(t *testing.T) {
		ctx := t.Context()
		c := newCoord(t)
		lim := c.Limiter()

		if _, _, err := lim.Take(ctx, "", 1, time.Minute); !errors.Is(err, coord.ErrInvalidInput) {
			t.Fatalf("empty key = %v", err)
		}
		if _, _, err := lim.Take(ctx, "k", 0, time.Minute); !errors.Is(err, coord.ErrInvalidInput) {
			t.Fatalf("zero limit = %v", err)
		}

		var acquired atomic.Int32
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				ok, _, err := lim.Take(ctx, "burst", 3, time.Minute)
				if err != nil {
					t.Errorf("Take: %v", err)
					return
				}
				if ok {
					acquired.Add(1)
				}
			})
		}
		wg.Wait()
		if acquired.Load() != 3 {
			t.Fatalf("acquired = %d, want 3", acquired.Load())
		}
		if ok, retry, err := lim.Take(ctx, "burst", 3, time.Minute); err != nil || ok || retry <= 0 {
			t.Fatalf("exhausted Take = (%v, %v, %v), want (false, >0, nil)", ok, retry, err)
		}

		// Hot config update (limit or window changed) must reset the bucket cleanly instead of erroring.
		if ok, _, err := lim.Take(ctx, "burst", 5, time.Minute); err != nil || !ok {
			t.Fatalf("limit update Take = (%v, %v), want (true, nil)", ok, err)
		}
		if ok, _, err := lim.Take(ctx, "burst", 5, 2*time.Minute); err != nil || !ok {
			t.Fatalf("window update Take = (%v, %v), want (true, nil)", ok, err)
		}
		if err := lim.Reset(ctx, "burst"); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		if ok, _, err := lim.Take(ctx, "burst", 1, time.Minute); err != nil || !ok {
			t.Fatalf("post-Reset Take = (%v, %v), want (true, nil)", ok, err)
		}
	})

	t.Run("RevisionsMonotonicAndSpecialChannels", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := newCoord(t)
		revs := c.Revisions()

		chName := coord.RevisionChannel("policy:tenant a/*")
		sub1, err := revs.SubscribeRevisions(ctx, chName)
		if err != nil {
			t.Fatalf("SubscribeRevisions 1: %v", err)
		}
		sub2, err := revs.SubscribeRevisions(ctx, chName)
		if err != nil {
			t.Fatalf("SubscribeRevisions 2: %v", err)
		}
		for _, r := range []int64{2, 5, 3, 7} {
			if err := revs.PublishRevision(ctx, chName, r); err != nil {
				t.Fatalf("PublishRevision(%d): %v", r, err)
			}
		}
		waitRev := func(ch <-chan int64) int64 {
			t.Helper()
			deadline := time.After(2 * time.Second)
			var last int64
			for last < 7 {
				select {
				case v, ok := <-ch:
					if !ok {
						t.Fatalf("channel closed early at %d", last)
					}
					if v < last {
						t.Fatalf("non-monotonic revision %d after %d", v, last)
					}
					last = v
				case <-deadline:
					t.Fatalf("timed out at rev %d, want 7", last)
				}
			}
			return last
		}
		if got := waitRev(sub1); got != 7 {
			t.Fatalf("sub1 = %d, want 7", got)
		}
		if got := waitRev(sub2); got != 7 {
			t.Fatalf("sub2 = %d, want 7", got)
		}
	})

	t.Run("CloseRejectsFurtherOps", func(t *testing.T) {
		ctx := t.Context()
		c := newCoord(t)
		sub, err := c.Revisions().SubscribeRevisions(ctx, coord.PolicyRevision)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case _, ok := <-sub:
			if ok {
				// drain at most one buffered value then expect close
				if _, ok2 := <-sub; ok2 {
					t.Fatal("subscriber remained open after Close")
				}
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for subscriber close")
		}
		if err := c.Ephemeral().Set(ctx, "ns", "k", []byte("v"), time.Minute); !errors.Is(err, coord.ErrClosed) {
			t.Fatalf("Set after Close = %v, want ErrClosed", err)
		}
		if _, _, err := c.Limiter().Take(ctx, "k", 1, time.Minute); !errors.Is(err, coord.ErrClosed) {
			t.Fatalf("Take after Close = %v, want ErrClosed", err)
		}
		if err := c.Revisions().PublishRevision(ctx, coord.PolicyRevision, 1); !errors.Is(err, coord.ErrClosed) {
			t.Fatalf("PublishRevision after Close = %v, want ErrClosed", err)
		}
	})
}
