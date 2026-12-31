package objstorecoord

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

type blockingViewStore struct {
	objstore.Store
	entered, released chan struct{}
}

func (s *blockingViewStore) View(ctx context.Context, ranges []objstore.Range) (objstore.View, error) {
	close(s.entered)
	defer close(s.released)
	<-ctx.Done()
	return objstore.View{}, ctx.Err()
}

func TestCloseCancelsSubscriptionStartup(t *testing.T) {
	st := memory.New()
	t.Cleanup(func() { _ = st.Close() })
	b := &blockingViewStore{Store: st, entered: make(chan struct{}), released: make(chan struct{})}
	c, err := New(b, Config{Scope: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := c.SubscribeRevisions(ctx, coord.PolicyRevision)
		result <- err
	}()
	select {
	case <-b.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("subscription startup never entered View")
	}
	closed := make(chan struct{})
	go func() { _ = c.Close(); close(closed) }()
	select {
	case <-closed:
		select {
		case <-b.released:
		default:
			t.Fatal("Close returned before pending subscription initialization terminated")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel pending subscription")
	}
	select {
	case err := <-result:
		if !errors.Is(err, coord.ErrClosed) {
			t.Fatalf("subscription startup after Close = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("subscription did not terminate")
	}
}

type nonResumableStore struct {
	objstore.Store
	beforeWatch func()
	once        sync.Once
}

func (s *nonResumableStore) Watch(ctx context.Context, ranges ...objstore.Range) (<-chan objstore.RevisionBatch, error) {
	s.once.Do(s.beforeWatch)
	return s.Store.Watch(ctx, ranges...)
}

func waitRevision(t *testing.T, ch <-chan int64, want int64) {
	t.Helper()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case rev, ok := <-ch:
			if !ok {
				t.Fatalf("revision stream ended before %d", want)
			}
			if rev >= want {
				return
			}
		case <-timeout:
			t.Fatalf("revision %d not observed", want)
		}
	}
}

func TestNonResumableWatchHasCoherentBaseline(t *testing.T) {
	st := memory.New()
	defer st.Close()
	c, err := New(st, Config{Scope: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := t.Context()
	if err := c.PublishRevision(ctx, coord.PolicyRevision, 1); err != nil {
		t.Fatal(err)
	}
	w := &nonResumableStore{Store: st, beforeWatch: func() {
		if err := c.PublishRevision(ctx, coord.PolicyRevision, 2); err != nil {
			t.Error(err)
		}
	}}
	reader, err := New(w, Config{Scope: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	sub, err := reader.SubscribeRevisions(ctx, coord.PolicyRevision)
	if err != nil {
		t.Fatal(err)
	}
	waitRevision(t, sub, 2)
}

type intermittentWatchStore struct {
	objstore.Store
	first <-chan objstore.RevisionBatch
	calls atomic.Int32
}

func (s *intermittentWatchStore) Watch(ctx context.Context, ranges ...objstore.Range) (<-chan objstore.RevisionBatch, error) {
	switch s.calls.Add(1) {
	case 1:
		return s.first, nil
	case 2:
		return nil, errors.New("temporary watch outage")
	default:
		return s.Store.Watch(ctx, ranges...)
	}
}

func TestSubscriptionRecoversFromTransientWatchFailure(t *testing.T) {
	st := memory.New()
	defer st.Close()
	first := make(chan objstore.RevisionBatch)
	w := &intermittentWatchStore{Store: st, first: first}
	c, err := New(w, Config{Scope: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := t.Context()
	if err := c.PublishRevision(ctx, coord.PolicyRevision, 1); err != nil {
		t.Fatal(err)
	}
	sub, err := c.SubscribeRevisions(ctx, coord.PolicyRevision)
	if err != nil {
		t.Fatal(err)
	}
	waitRevision(t, sub, 1)
	if err := c.PublishRevision(ctx, coord.PolicyRevision, 2); err != nil {
		t.Fatal(err)
	}
	close(first)
	waitRevision(t, sub, 2)
	if err := c.PublishRevision(ctx, coord.PolicyRevision, 3); err != nil {
		t.Fatal(err)
	}
	waitRevision(t, sub, 3)
}

type rejectingStore struct {
	objstore.Store
}

func (rejectingStore) Apply(context.Context, []objstore.Change) (int64, error) {
	return 0, objstore.ErrConflict
}

func (rejectingStore) DeleteIfRevision(context.Context, objstore.Key, int64) error {
	return &objstore.FenceError{}
}

func TestCoordReportsConflictsAndFenceLoss(t *testing.T) {
	st := memory.New()
	defer st.Close()
	ctx := t.Context()
	now := time.Now()
	cfg := Config{Scope: "test", Now: func() time.Time { return now }, MaxRetries: 1}
	c, err := New(st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Set(ctx, "ns", "test", nil, time.Second); err != nil {
		t.Fatal(err)
	}
	reject, err := New(rejectingStore{Store: st}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reject.Close()
	_, found, err := reject.GetAndDelete(ctx, "ns", "test")
	if found || !errors.Is(err, objstore.ErrConflict) {
		t.Errorf("conflict should not appear as absence: %v %v", found, err)
	}
	now = now.Add(time.Second)
	n, err := reject.PruneExpired(ctx, 1)
	if n != 0 || !objstore.IsFenceRejected(err) {
		t.Errorf("prune fence loss = %d, %v", n, err)
	}
}

func TestCoordinatorRejectsInvalidDurableRecordsAndOverflow(t *testing.T) {
	st := memory.New()
	defer st.Close()
	c, err := New(st, Config{Scope: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := t.Context()
	if err := c.Set(ctx, "ns", "overlong", nil, time.Duration(math.MaxInt64)); !errors.Is(err, coord.ErrInvalidInput) {
		t.Errorf("out-of-range expiry Set = %v", err)
	}
	if _, _, err := c.Take(ctx, "overlong", 1, time.Duration(math.MaxInt64)); !errors.Is(err, coord.ErrInvalidInput) {
		t.Errorf("out-of-range limiter window = %v", err)
	}
	put := func(key objstore.Key, raw string) {
		t.Helper()
		if _, err := st.Put(ctx, objstore.Object{Key: key, Data: []byte(raw)}); err != nil {
			t.Fatal(err)
		}
	}
	ephemeral := c.ephemeralKey("ns", "broken")
	put(ephemeral, "{")
	if _, ok, err := c.GetAndDelete(ctx, "ns", "broken"); ok || err == nil {
		t.Errorf("malformed ephemeral record = %v %v", ok, err)
	}
	if _, err := st.Get(ctx, ephemeral); err != nil {
		t.Errorf("malformed record lost: %v", err)
	}
	put(c.limiterKey("broken"), "{}")
	if allowed, _, err := c.Take(ctx, "broken", 1, time.Minute); allowed || err == nil {
		t.Errorf("malformed limiter record = %v %v", allowed, err)
	}
	put(c.revisionKey(coord.PolicyRevision), "{}")
	if err := c.PublishRevision(ctx, coord.PolicyRevision, 1); err == nil {
		t.Error("malformed revision record silently overwritten")
	}
}

func TestPublishRevisionDoesNotRewriteAnEqualOrOlderReceipt(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	defer st.Close()
	c, err := New(st, Config{Scope: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, rev := range []int64{4, 4, 1} {
		if err := c.PublishRevision(ctx, coord.PolicyRevision, rev); err != nil {
			t.Fatal(err)
		}
		obj, err := st.Get(ctx, c.revisionKey(coord.PolicyRevision))
		if err != nil || obj.Revision != 1 {
			t.Fatalf("publish %d: got storage revision %d, error %v", rev, obj.Revision, err)
		}
	}
}
