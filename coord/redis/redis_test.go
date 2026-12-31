package redis

import (
	"context"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastiam/coord/coordtest"
	goredis "github.com/redis/go-redis/v9"
)

func TestRedisCoordinatorValidationKeyIsolationAndScripts(t *testing.T) {
	if _, err := New(context.Background(), Options{Prefix: "bad prefix!", Redis: goredis.Options{Addr: "127.0.0.1:6379"}}); !errors.Is(err, coord.ErrInvalidInput) {
		t.Fatalf("bad prefix err = %v", err)
	}
	if _, err := New(context.Background(), Options{Prefix: "ok", Redis: goredis.Options{}}); !errors.Is(err, coord.ErrInvalidInput) {
		t.Fatalf("empty addr err = %v", err)
	}
	if _, err := New(context.Background(), Options{Prefix: "ok", Universal: &goredis.UniversalOptions{}}); !errors.Is(err, coord.ErrInvalidInput) {
		t.Fatalf("empty universal addrs err = %v", err)
	}
	c := &Coordinator{prefix: "iam:test:"}
	if c.key("state", "a", "b:c") == c.key("state", "a:b", "c") {
		t.Fatal("namespace key collision detected")
	}
	// Revision keys must be hashed so special characters cannot collide or inject Redis key segments.
	rk := c.revKey(coord.RevisionChannel("policy:tenant a/*"))
	if strings.Contains(rk, " ") || strings.Contains(rk, "*") {
		t.Fatalf("unhashed revision key: %q", rk)
	}
	if c.revKey("a") == c.revKey("b") || c.pubsubChannel("a") == c.revKey("a") {
		t.Fatal("revision/pubsub key collision")
	}
	if takeScript.Hash() == "" || publishScript.Hash() == "" {
		t.Fatal("Lua scripts missing hash")
	}
	// Verify takeScript resets bucket on limit/window mismatch rather than returning -1.
	if strings.Contains(takeScriptSrc, "return -1") {
		t.Fatal("takeScript still returns -1 on config change instead of resetting bucket")
	}
}

func TestRedisCoordinatorLiveConformance(t *testing.T) {
	addr := os.Getenv("FASTIAM_REDIS_ADDR")
	if addr == "" {
		t.Skip("FASTIAM_REDIS_ADDR not set; skipping live Redis conformance check")
	}
	coordtest.Run(t, func(t *testing.T) coord.Coordinator {
		prefix := "test-" + strings.ReplaceAll(t.Name(), "/", "-")
		if len(prefix) > 70 {
			prefix = prefix[:70]
		}
		live, err := New(context.Background(), Options{
			Prefix: prefix,
			Redis:  goredis.Options{Addr: addr},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = live.Close() })
		return live
	})
}

func TestNewSubscriptionReconcilesExistingSubscribers(t *testing.T) {
	h := channelHub{subs: make(map[chan int64]struct{})}
	first, second := make(chan int64, 1), make(chan int64, 1)
	h.subscribe(first, 1)
	h.subscribe(second, 2)
	h.broadcast(1) // An older push arriving later must not hide the reconciled revision.
	for _, sub := range []chan int64{first, second} {
		select {
		case got := <-sub:
			if got != 2 {
				t.Fatalf("revision = %d, want 2", got)
			}
		default:
			t.Fatal("missing reconciled revision")
		}
	}
}

type lifecycleClient struct {
	goredis.UniversalClient
	cancelGet     func()
	subEntered    chan struct{}
	subTerminated chan struct{}
}

func (s *lifecycleClient) Get(ctx context.Context, _ string) *goredis.StringCmd {
	if s.cancelGet != nil {
		s.cancelGet()
	}
	return goredis.NewStringResult("0000000000000000001", nil)
}

func (*lifecycleClient) Ping(context.Context) *goredis.StatusCmd {
	return goredis.NewStatusResult("PONG", nil)
}

func (s *lifecycleClient) Subscribe(ctx context.Context, _ ...string) *goredis.PubSub {
	if s.subEntered != nil {
		close(s.subEntered)
		<-ctx.Done()
		close(s.subTerminated)
	}
	return nil
}

func TestSubscriptionChecksCancellationAfterInitialRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	c, err := New(t.Context(), Options{Prefix: "test", Client: &lifecycleClient{cancelGet: cancel}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.SubscribeRevisions(ctx, coord.PolicyRevision); !errors.Is(err, context.Canceled) {
		t.Fatalf("subscription after cancelled initial read: %v", err)
	}
}

func TestCloseWaitsForRevisionHub(t *testing.T) {
	s := &lifecycleClient{subEntered: make(chan struct{}), subTerminated: make(chan struct{})}
	c, err := New(t.Context(), Options{Prefix: "test", Client: s})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.SubscribeRevisions(t.Context(), coord.PolicyRevision); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.subEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("hub did not enter backend subscription")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.subTerminated:
	default:
		t.Fatal("Close returned with an active backend subscription")
	}
}

func TestRedisRevisionRepresentation(t *testing.T) {
	ctx := t.Context()
	// GET and Lua must agree about whether an existing value is valid.
	// Otherwise a bad high-water mark can silently suppress all notifications.
	malformed := []string{"+000000000000000001", "0000000000000000000", "9223372036854775808", "00000000000000000x1"}
	for _, raw := range malformed {
		if _, err := parseRevision(raw); err == nil {
			t.Errorf("accepted malformed revision %q", raw)
		}
	}
	if got, err := parseRevision("9223372036854775807"); got != math.MaxInt64 || err != nil {
		t.Fatalf("max revision %d, %v", got, err)
	}
	t.Run("LiveMonotonicPublication", func(t *testing.T) {
		addr := os.Getenv("FASTIAM_REDIS_ADDR")
		if addr == "" {
			t.Skip("FASTIAM_REDIS_ADDR not set")
		}
		c, err := New(ctx, Options{Prefix: "test-revision-format", Redis: goredis.Options{Addr: addr}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		key := c.revKey(coord.PolicyRevision)
		defer c.db.Del(ctx, key)
		for _, raw := range malformed {
			if err := c.db.Set(ctx, key, raw, time.Minute).Err(); err != nil {
				t.Fatal(err)
			}
			if err := c.PublishRevision(ctx, coord.PolicyRevision, 2); err == nil {
				t.Errorf("reported success on malformed stored revision %q", raw)
			}
		}
	})
}
