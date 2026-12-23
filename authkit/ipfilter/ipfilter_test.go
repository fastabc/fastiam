package ipfilter

import (
	"net/netip"
	"testing"
)

func TestIPFilterFailClosedAndFKR05MappedPrefixes(t *testing.T) {
	disabled, err := New(Config{Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if !disabled.Allowed("198.51.100.1") || !disabled.Allow(netip.Addr{}) {
		t.Fatal("disabled filter must allow all")
	}

	emptyEnabled, err := New(Config{Enabled: true, CIDRs: []string{"  ", ""}})
	if err != nil {
		t.Fatal(err)
	}
	if emptyEnabled.Allowed("192.0.2.1") || emptyEnabled.Allowed("127.0.0.1") || emptyEnabled.Allow(netip.MustParseAddr("::1")) {
		t.Fatal("enabled filter with empty CIDRs must fail closed")
	}

	// FK-R05 regression: <96-bit IPv4-mapped IPv6 prefix MUST NOT collapse to 0.0.0.0/0.
	shortMapped, err := New(Config{Enabled: true, CIDRs: []string{"::ffff:192.0.2.0/88"}})
	if err != nil {
		t.Fatal(err)
	}
	if shortMapped.Allowed("198.51.100.1") {
		t.Fatal("FK-R05 regression: ::ffff:192.0.2.0/88 matched unrelated IPv4 198.51.100.1")
	}
	if shortMapped.Allowed("::ffff:198.51.100.1") {
		t.Fatal("FK-R05 regression: ::ffff:192.0.2.0/88 matched unrelated mapped IPv4 ::ffff:198.51.100.1")
	}

	// >=96-bit mapped prefix matches IPv4 addresses cleanly.
	mapped120, err := New(Config{Enabled: true, CIDRs: []string{"::ffff:192.0.2.0/120"}})
	if err != nil {
		t.Fatal(err)
	}
	if !mapped120.Allowed("192.0.2.5") || !mapped120.Allowed("::ffff:192.0.2.42") {
		t.Fatal("::ffff:192.0.2.0/120 should allow 192.0.2.5 and ::ffff:192.0.2.42")
	}
	if mapped120.Allowed("198.51.100.1") {
		t.Fatal("::ffff:192.0.2.0/120 must reject 198.51.100.1")
	}

	mixed, err := New(Config{Enabled: true, CIDRs: []string{"10.0.0.0/8", "203.0.113.7", "2001:db8::/32"}})
	if err != nil {
		t.Fatal(err)
	}
	if !mixed.AllowedRemoteAddr("10.1.2.3:8443") || !mixed.Allowed("203.0.113.7") || !mixed.Allowed("2001:db8::1") {
		t.Fatal("expected mixed allowlist entries to match")
	}
	if mixed.Allowed("not-an-ip") || mixed.Allowed("203.0.113.8") {
		t.Fatal("unexpected match for invalid/unlisted IP")
	}
}
