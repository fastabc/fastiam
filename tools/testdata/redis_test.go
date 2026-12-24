package consumer_test

import (
	redis "github.com/fastabc/fastiam/coord/redis"
	"testing"
)

func TestRedisSDKConfiguration(t *testing.T) {
	// No address means the constructor must reject before any network I/O.
	c, err := redis.New(t.Context(), redis.Options{Prefix: "fixture"})
	if c != nil || err == nil {
		t.Fatal("missing Redis configuration accepted")
	}
}
