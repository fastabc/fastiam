package ipfilter

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/fastabc/fastkit/netx"
	"github.com/fastabc/fastkit/ruleset"
)

// Config configures an IP / CIDR allowlist gate.
type Config struct {
	Enabled bool     `json:"enabled"`
	CIDRs   []string `json:"cidrs"`
}

// Validate verifies that every non-empty entry in CIDRs is a valid IP address or CIDR prefix,
// regardless of whether Enabled is currently true or false.
func (c Config) Validate() error {
	_, err := parsePrefixes(c.CIDRs)
	return err
}

// Matcher is an immutable, pre-compiled IP and CIDR allowlist delegating
// interval matching to fastkit/ruleset.IPSet (includes FK-R05 mapped-prefix safety).
type Matcher struct {
	enabled bool
	set     *ruleset.IPSet
}

func parsePrefixes(cidrs []string) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		pfx, err := netx.ParsePrefixOrAddr(s)
		if err != nil {
			return nil, fmt.Errorf("ipfilter: invalid entry %q: %w", s, err)
		}
		prefixes = append(prefixes, pfx)
	}
	return prefixes, nil
}

// New validates cfg (including CIDRs even when Enabled is false) and pre-compiles all
// IP addresses and CIDR prefixes. When Enabled is true and CIDRs has no effective entries,
// the matcher fails closed.
func New(cfg Config) (*Matcher, error) {
	prefixes, err := parsePrefixes(cfg.CIDRs)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return &Matcher{enabled: false}, nil
	}
	return &Matcher{enabled: true, set: ruleset.CompileIPSet(prefixes)}, nil
}

// NewFromPrefixes compiles pre-parsed netip.Prefix entries (such as output from
// fastkit/geo.LoadGeoIPPrefixes) into an immutable IPSet allowlist matcher.
// Invalid or zoned prefixes are rejected regardless of enabled.
func NewFromPrefixes(enabled bool, prefixes []netip.Prefix) (*Matcher, error) {
	clean := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || p.Addr().Zone() != "" {
			return nil, fmt.Errorf("ipfilter: invalid prefix %q", p.String())
		}
		clean = append(clean, p)
	}
	if !enabled {
		return &Matcher{enabled: false}, nil
	}
	return &Matcher{enabled: true, set: ruleset.CompileIPSet(clean)}, nil
}

// Enabled reports whether allowlist enforcement is turned on.
func (m *Matcher) Enabled() bool {
	return m != nil && m.enabled
}

// Allow reports whether addr is permitted by the allowlist policy.
// When enforcement is enabled, an invalid or zoned address or empty allowlist is denied.
func (m *Matcher) Allow(addr netip.Addr) bool {
	if m == nil || !m.enabled {
		return true
	}
	if !addr.IsValid() || addr.Zone() != "" || m.set == nil {
		return false
	}
	return m.set.Contains(addr.Unmap())
}

// Allowed reports whether remoteIP is permitted by the allowlist policy.
func (m *Matcher) Allowed(remoteIP string) bool {
	if m == nil || !m.enabled {
		return true
	}
	addr, ok := parseAddr(remoteIP)
	if !ok {
		return false
	}
	return m.Allow(addr)
}

// AllowedRemoteAddr accepts a bare IP, bracketed IPv6 literal ("[::1]"), or host:port string.
func (m *Matcher) AllowedRemoteAddr(remoteAddr string) bool {
	if m == nil || !m.enabled {
		return true
	}
	if addr, err := netx.ParseRemoteAddr(remoteAddr); err == nil {
		return m.Allow(addr)
	}
	s := strings.TrimSpace(remoteAddr)
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		if addr, ok := parseAddr(s[1 : len(s)-1]); ok {
			return m.Allow(addr)
		}
	}
	return false
}

// Contains strictly checks whether remoteIP matches at least one configured IP or CIDR.
func (m *Matcher) Contains(remoteIP string) bool {
	if m == nil || !m.enabled {
		return false
	}
	addr, ok := parseAddr(remoteIP)
	if !ok {
		return false
	}
	return m.Allow(addr)
}

// ContainsAddr strictly checks whether addr matches at least one configured IP or CIDR.
func (m *Matcher) ContainsAddr(addr netip.Addr) bool {
	if m == nil || !m.enabled || !addr.IsValid() || m.set == nil {
		return false
	}
	return m.set.Contains(addr.Unmap())
}

func parseAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
