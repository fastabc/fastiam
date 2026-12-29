// Package geo bridges fastkit/geo geolocation, ASN, and GeoIP prefix loading
// into FastIAM's SessionGeo, ipfilter, and ABAC env contracts while keeping
// the root fastiam module on Go 1.25.0 with zero external dependencies.
package geo

import (
	"fmt"
	"net/netip"
	"strconv"

	"github.com/fastabc/fastiam/authkit/ipfilter"
	domainid "github.com/fastabc/fastiam/domain/identity"
	fkgeo "github.com/fastabc/fastkit/geo"
	"github.com/fastabc/fastkit/netx"
)

// LookupSource abstracts both hot-reloading *fkgeo.Provider and immutable *fkgeo.DB.
type LookupSource interface {
	LookupLocation(netip.Addr) fkgeo.Location
	LookupASN(netip.Addr) fkgeo.ASN
}

// SessionLookup builds a SessionGeo lookup callback for httpapi/identity and
// httpapi/admin. It strictly parses a single IP via fastkit/netx.ParseRemoteAddr
// (never comma-splitting XFF via geo.ParseClientIP), skips non-public addresses,
// and combines City + ASN data into SessionGeo (falling back to city for ASN if
// asn is nil and city carries ASN records).
func SessionLookup(city, asn LookupSource) func(ip string) *domainid.SessionGeo {
	if city == nil && asn == nil {
		return nil
	}
	return func(rawIP string) *domainid.SessionGeo {
		addr, err := netx.ParseRemoteAddr(rawIP)
		if err != nil || fkgeo.IsNonPublicAddr(addr) {
			return nil
		}
		var out domainid.SessionGeo
		if city != nil {
			loc := city.LookupLocation(addr)
			out.Country = loc.Country
			out.CountryCode = loc.CountryCode
			out.Region = loc.Region
			out.City = loc.City
			if asn == nil {
				a := city.LookupASN(addr)
				out.ASN = a.Number
				out.ASNOrg = a.Org
			}
		}
		if asn != nil {
			a := asn.LookupASN(addr)
			out.ASN = a.Number
			out.ASNOrg = a.Org
		}
		if out == (domainid.SessionGeo{}) {
			return nil
		}
		return &out
	}
}

// LoadIPFilter compiles a fastkit/geo GeoIP.dat/MMDB country code selection plus
// optional extra CIDRs directly into an immutable ipfilter.Matcher without
// string round-trips.
func LoadIPFilter(datPath string, extraCIDRs []string, wantedCodes ...string) (*ipfilter.Matcher, error) {
	byCode, err := fkgeo.LoadGeoIPPrefixes(datPath, wantedCodes...)
	if err != nil {
		return nil, fmt.Errorf("authkit/geo: load prefixes: %w", err)
	}
	var prefixes []netip.Prefix
	for _, list := range byCode {
		prefixes = append(prefixes, list...)
	}
	for _, raw := range extraCIDRs {
		if p, perr := netip.ParsePrefix(raw); perr == nil {
			prefixes = append(prefixes, p)
			continue
		}
		addr, aerr := netip.ParseAddr(raw)
		if aerr != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("authkit/geo: invalid extra CIDR %q", raw)
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return ipfilter.NewFromPrefixes(true, prefixes)
}

// EnrichEnv enriches an ABAC evaluation environment map with country_code, city,
// asn, and asn_org fields resolved from a strictly parsed single public IP.
func EnrichEnv(env map[string]string, city, asn LookupSource, rawIP string) map[string]string {
	lookup := SessionLookup(city, asn)
	if lookup == nil {
		return env
	}
	geo := lookup(rawIP)
	if geo == nil {
		return env
	}
	out := make(map[string]string, len(env)+4)
	for k, v := range env {
		out[k] = v
	}
	if geo.CountryCode != "" {
		out["country_code"] = geo.CountryCode
	}
	if geo.City != "" {
		out["city"] = geo.City
	}
	if geo.ASN != 0 {
		out["asn"] = strconv.FormatUint(uint64(geo.ASN), 10)
	}
	if geo.ASNOrg != "" {
		out["asn_org"] = geo.ASNOrg
	}
	return out
}
