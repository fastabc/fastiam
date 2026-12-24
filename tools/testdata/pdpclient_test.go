package consumer_test

import (
	"errors"
	"github.com/fastabc/fastiam/sdk/pdpclient"
	"testing"
)

func TestClientSDKConfiguration(t *testing.T) {
	client, err := pdpclient.New(pdpclient.Options{})
	if client != nil || !errors.Is(err, pdpclient.ErrInvalid) {
		t.Fatal("missing client configuration accepted")
	}
}
