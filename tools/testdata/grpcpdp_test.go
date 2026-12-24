package consumer_test

import (
	"crypto/tls"
	grpcpdp "github.com/fastabc/fastiam/pdp/grpcpdp"
	"testing"
)

func TestServerSDKConfiguration(t *testing.T) {
	// Constructor-only smoke; no listener, remote auth, or test credentials.
	server, err := grpcpdp.New(nil, tls.Certificate{}, nil, grpcpdp.WithTrustedDomains("fixture.test"))
	if server != nil || err == nil {
		t.Fatal("missing server configuration accepted")
	}
}
