package consumer_test

import (
	"github.com/fastabc/fastiam/hasher/argon2"
	"testing"
)

func TestArgonSDK(t *testing.T) {
	h, err := argon2.New(argon2.Params{Memory: 8192, Time: 1, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := h.Hash("synthetic-fixture-password")
	if err != nil || !h.Verify("synthetic-fixture-password", hash) {
		t.Fatal("fixture hash failed", err)
	}
}
