package redis

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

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
