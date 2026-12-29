package consumer_test

import (
	"net/netip"
	"testing"

	"github.com/fastabc/fastiam/authkit/geo"
	fkgeo "github.com/fastabc/fastkit/geo"
)

type fixtureGeo struct{}

func (fixtureGeo) LookupLocation(netip.Addr) fkgeo.Location {
	return fkgeo.Location{Country: "United States", CountryCode: "US", City: "San Jose"}
}
func (fixtureGeo) LookupASN(netip.Addr) fkgeo.ASN {
	return fkgeo.ASN{Number: 13335, Org: "Cloudflare, Inc."}
}

func TestGeoSDK(t *testing.T) {
	fn := geo.SessionLookup(fixtureGeo{}, nil)
	if fn == nil {
		t.Fatal("expected lookup function")
	}
	got := fn("1.1.1.1")
	if got == nil || got.CountryCode != "US" || got.ASN != 13335 {
		t.Fatalf("unexpected geo result: %+v", got)
	}
}
