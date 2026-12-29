package consumer_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/fastabc/fastiam/authkit/geo"
)

func TestGeoSDK(t *testing.T) {
	// Minimal GeoIP.dat: US contains the documentation prefix 203.0.113.0/24.
	// No independent dependency on the underlying FastKit Geo SDK is needed.
	data := []byte{0x0a, 0x0e, 0x0a, 0x02, 'U', 'S', 0x12, 0x08, 0x0a, 0x04, 203, 0, 113, 0, 0x10, 24}
	path := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	matcher, err := geo.LoadIPFilter(path, []string{"192.0.2.0/24"}, "US")
	if err != nil {
		t.Fatal(err)
	}
	if !matcher.Enabled() || !matcher.Allow(netip.MustParseAddr("203.0.113.17")) ||
		!matcher.Allow(netip.MustParseAddr("192.0.2.17")) || matcher.Allow(netip.MustParseAddr("198.51.100.17")) {
		t.Fatal("Geo SDK did not preserve compiled prefixes and filtering")
	}
	if geo.SessionLookup(nil, nil) != nil {
		t.Fatal("expected no lookup callback without a source")
	}
}
