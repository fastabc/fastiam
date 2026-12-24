package consumer_test

import (
	"testing"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/store/memory"
)

func TestRootSDK(t *testing.T) {
	rt, err := fastiam.NewSingleRealm(memory.New(), fastiam.SingleRealmConfig{
		SigningSecret: []byte("synthetic-test-secret-32-byte-1234"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
}
