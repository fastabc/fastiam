package redis

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/fastabc/fastiam/coord"
	goredis "github.com/redis/go-redis/v9"
)

func TestRedisCoordinatorValidationAndKeyIsolation(t *testing.T) {
	if _, err := New(context.Background(), Options{Prefix: "bad prefix!", Redis: goredis.Options{Addr: "127.0.0.1:6379"}}); !errors.Is(err, coord.ErrInvalidInput) {
		t.Fatalf("bad prefix err = %v", err)
	}
	if _, err := New(context.Background(), Options{Prefix: "ok", Redis: goredis.Options{}}); !errors.Is(err, coord.ErrInvalidInput) {
		t.Fatalf("empty addr err = %v", err)
	}
	c := &Coordinator{prefix: "iam:test:"}
	if c.key("state", "a", "b:c") == c.key("state", "a:b", "c") {
		t.Fatal("namespace key collision detected")
	}
	if takeScript.Hash() == "" || publishScript.Hash() == "" {
		t.Fatal("Lua scripts missing hash")
	}
	addr := os.Getenv("FASTIAM_REDIS_ADDR")
	if addr == "" {
		t.Skip("FASTIAM_REDIS_ADDR not set; skipping live Redis integration check")
	}
	live, err := New(context.Background(), Options{Prefix: "test", Redis: goredis.Options{Addr: addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if err := live.Set(context.Background(), "ns", "k1", []byte("v1"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	got, ok, err := live.GetAndDelete(context.Background(), "ns", "k1")
	if err != nil || !ok || string(got) != "v1" {
		t.Fatalf("live GetAndDelete: %q %v %v", got, ok, err)
	}
}
