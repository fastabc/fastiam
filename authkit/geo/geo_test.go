package geo_test

import (
	"net/netip"
	"testing"

	"github.com/fastabc/fastiam/authkit/geo"
	fkgeo "github.com/fastabc/fastkit/geo"
)

type stubGeo struct {
	loc fkgeo.Location
	asn fkgeo.ASN
}

func (s stubGeo) LookupLocation(netip.Addr) fkgeo.Location { return s.loc }
func (s stubGeo) LookupASN(netip.Addr) fkgeo.ASN           { return s.asn }

func TestSessionLookupAndEnrichEnv(t *testing.T) {
	if geo.SessionLookup(nil, nil) != nil {
		t.Fatal("nil sources must return nil callback")
	}
	city := stubGeo{
		loc: fkgeo.Location{Country: "Japan", CountryCode: "JP", Region: "Tokyo", City: "Tokyo"},
		asn: fkgeo.ASN{Number: 64512, Org: "City Fallback"},
	}
	asn := stubGeo{asn: fkgeo.ASN{Number: 13335, Org: "Cloudflare, Inc."}}

	cb := geo.SessionLookup(city, asn)
	// Rejects comma-injected XFF, CIDR, zoned IPv6, and private/loopback addresses.
	for _, bad := range []string{"1.1.1.1, 8.8.8.8", "1.1.1.0/24", "fe80::1%eth0", "127.0.0.1", "10.0.0.1", "::1", "not-an-ip"} {
		if got := cb(bad); got != nil {
			t.Fatalf("cb(%q) = %+v, want nil", bad, got)
		}
	}
	got := cb("1.1.1.1")
	if got == nil || got.CountryCode != "JP" || got.City != "Tokyo" || got.ASN != 13335 || got.ASNOrg != "Cloudflare, Inc." {
		t.Fatalf("cb(1.1.1.1) = %+v", got)
	}
	// When asn is nil, falls back to city's ASN.
	fallback := geo.SessionLookup(city, nil)("1.1.1.1")
	if fallback == nil || fallback.ASN != 64512 || fallback.ASNOrg != "City Fallback" {
		t.Fatalf("city ASN fallback = %+v", fallback)
	}
	env := geo.EnrichEnv(map[string]string{"existing": "1"}, city, asn, "1.1.1.1")
	if env["existing"] != "1" || env["country_code"] != "JP" || env["city"] != "Tokyo" || env["asn"] != "13335" || env["asn_org"] != "Cloudflare, Inc." {
		t.Fatalf("EnrichEnv = %+v", env)
	}
}
