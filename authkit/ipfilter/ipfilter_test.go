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

	// Disabled filter with malformed CIDR must still fail Validate/New (F-ROB-07).
	if err := (Config{Enabled: false, CIDRs: []string{"not-a-cidr"}}).Validate(); err == nil {
		t.Fatal("Config.Validate must reject invalid CIDR even when Enabled=false")
	}
	if _, err := New(Config{Enabled: false, CIDRs: []string{"999.999.999.999/24"}}); err == nil {
		t.Fatal("New must reject invalid CIDR even when Enabled=false")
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

	mixed, err := New(Config{Enabled: true, CIDRs: []string{"10.0.0.0/8", "203.0.113.7", "2001:db8::/32", "::1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !mixed.AllowedRemoteAddr("10.1.2.3:8443") || !mixed.Allowed("203.0.113.7") || !mixed.Allowed("2001:db8::1") {
		t.Fatal("expected mixed allowlist entries to match")
	}
	// Bracketed IPv6 with and without port must both work; zoned IPv6 must be rejected.
	if !mixed.AllowedRemoteAddr("[::1]") || !mixed.AllowedRemoteAddr("[::1]:443") {
		t.Fatal("expected bracketed [::1] and [::1]:443 to match ::1")
	}
	if mixed.Allowed("fe80::1%eth0") || mixed.AllowedRemoteAddr("[fe80::1%eth0]:443") {
		t.Fatal("zoned IPv6 address must not be allowed")
	}
	if _, err := New(Config{Enabled: true, CIDRs: []string{"fe80::1%eth0/64"}}); err == nil {
		t.Fatal("zoned IPv6 CIDR must be rejected")
	}
	if mixed.Allowed("not-an-ip") || mixed.Allowed("203.0.113.8") {
		t.Fatal("unexpected match for invalid/unlisted IP")
	}
}

func TestNewFromPrefixes(t *testing.T) {
	disabled, err := NewFromPrefixes(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !disabled.Allowed("198.51.100.1") {
		t.Fatal("disabled prefix matcher must allow all")
	}
	if _, err := NewFromPrefixes(true, []netip.Prefix{{}}); err == nil {
		t.Fatal("invalid prefix must fail")
	}
	if _, err := NewFromPrefixes(true, []netip.Prefix{netip.MustParsePrefix("fe80::/64").Masked()}); err != nil {
		t.Fatalf("valid ipv6 prefix failed: %v", err)
	}
	m, err := NewFromPrefixes(true, []netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Allowed("203.0.113.9") || !m.Allowed("2001:db8::1") || m.Allowed("198.51.100.9") {
		t.Fatal("unexpected NewFromPrefixes match result")
	}
}
