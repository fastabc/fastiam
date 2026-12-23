package ipfilter

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/fastabc/fastkit/ruleset"
)

// Config configures an IP / CIDR allowlist gate.
type Config struct {
	Enabled bool     `json:"enabled"`
	CIDRs   []string `json:"cidrs"`
}

// Validate verifies that every non-empty entry in CIDRs is a valid IP address or CIDR prefix.
func (c Config) Validate() error {
	_, err := New(c)
	return err
}

// Matcher is an immutable, pre-compiled IP and CIDR allowlist delegating
// interval matching to fastkit/ruleset.IPSet (includes FK-R05 mapped-prefix safety).
type Matcher struct {
	enabled bool
	set     *ruleset.IPSet
}

// New validates cfg and pre-compiles all IP addresses and CIDR prefixes.
// When Enabled is true and CIDRs contains no effective entries, the matcher fails closed.
func New(cfg Config) (*Matcher, error) {
	if !cfg.Enabled {
		return &Matcher{enabled: false}, nil
	}
	var prefixes []netip.Prefix
	for _, raw := range cfg.CIDRs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("ipfilter: invalid CIDR %q: %w", s, err)
			}
			// Do not unmap <96-bit IPv4-mapped IPv6 prefixes; ruleset.CompileIPSet keeps
			// them in IPv6 range space so they never collapse to 0.0.0.0/0.
			prefixes = append(prefixes, pfx)
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("ipfilter: invalid IP %q: %w", s, err)
			}
			unmapped := addr.Unmap()
			bits := 128
			if unmapped.Is4() {
				bits = 32
			}
			prefixes = append(prefixes, netip.PrefixFrom(unmapped, bits))
		}
	}
	if len(prefixes) == 0 {
		return &Matcher{enabled: true, set: ruleset.CompileIPSet(nil)}, nil
	}
	return &Matcher{enabled: true, set: ruleset.CompileIPSet(prefixes)}, nil
}

// Enabled reports whether allowlist enforcement is turned on.
func (m *Matcher) Enabled() bool {
	return m != nil && m.enabled
}

// Allow reports whether addr is permitted by the allowlist policy.
// When enforcement is enabled, an invalid address or empty allowlist is denied.
func (m *Matcher) Allow(addr netip.Addr) bool {
	if m == nil || !m.enabled {
		return true
	}
	if !addr.IsValid() || m.set == nil {
		return false
	}
	return m.set.Contains(addr.Unmap())
}

// AllowedAddr is an alias for Allow.
func (m *Matcher) AllowedAddr(addr netip.Addr) bool {
	return m.Allow(addr)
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

// AllowedRemoteAddr accepts either a bare IP or a host:port string (such as http.Request.RemoteAddr).
func (m *Matcher) AllowedRemoteAddr(remoteAddr string) bool {
	if m == nil || !m.enabled {
		return true
	}
	s := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	return m.Allowed(s)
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
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
