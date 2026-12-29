package grpcpdp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/fastabc/fastiam/pdp/decision"
)

func TestRotatingTLSConfig(t *testing.T) {
	base, rotated := x509.NewCertPool(), x509.NewCertPool()
	for _, tc := range []struct {
		name string
		base *x509.CertPool
		next *tls.Config
		want *x509.CertPool
		fail bool
	}{
		{"base fallback", base, nil, nil, false},
		{"no base fallback", nil, nil, nil, true},
		{"no explicit trust", nil, &tls.Config{}, nil, true},
		{"inherit", base, &tls.Config{}, base, false},
		{"rotate", base, &tls.Config{ClientCAs: rotated}, rotated, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := rotatingTLSConfig(func(*tls.ClientHelloInfo) (*tls.Config, error) { return tc.next, nil }, tc.base)(nil)
			if tc.fail {
				if !errors.Is(err, decision.ErrInvalid) || got != nil {
					t.Fatalf("got config=%v err=%v", got != nil, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.next == nil {
				if got != nil {
					t.Fatal("did not defer to base config")
				}
				return
			}
			if got == nil || got == tc.next || got.ClientCAs != tc.want || got.ClientAuth != tls.RequireAndVerifyClientCert || got.MinVersion != tls.VersionTLS13 {
				t.Fatal("unexpected per-handshake configuration")
			}
			if tc.next.ClientAuth != tls.NoClientCert || tc.next.MinVersion != 0 {
				t.Fatal("mutated host config")
			}
		})
	}
}
