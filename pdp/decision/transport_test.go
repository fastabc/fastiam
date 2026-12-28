package decision_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/fastabc/fastiam/pdp/decision"
)

func TestVerifiedURIHandlesIncompleteCertificateChain(t *testing.T) {
	u, err := url.Parse("spiffe://example.test/workload")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{URIs: []*url.URL{u}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	state := &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, nil}}}
	if _, err := decision.VerifiedURI(state); !errors.Is(err, decision.ErrUnauthorized) {
		t.Fatalf("invalid chain error: %v", err)
	}
}
