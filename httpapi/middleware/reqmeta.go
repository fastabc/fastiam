package middleware

import (
	"errors"
	"net/http"
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastkit/netx"
)

// normalizeAuthority canonicalizes an ASCII HTTP host[:port] via fastkit/netx,
// stripping a single trailing DNS dot and default ports (80 for HTTP, 443 for HTTPS).
func normalizeAuthority(raw string, https bool) (string, error) {
	defaultPort := uint16(80)
	if https {
		defaultPort = 443
	}
	a, err := netx.ParseAuthority(strings.TrimSpace(raw), netx.AuthorityOptions{
		DefaultPort:      defaultPort,
		AllowTrailingDot: true,
		AllowBareIPv6:    true,
		UnmapIPv4Mapped:  true,
	})
	if err != nil {
		return "", errors.New("middleware: invalid authority")
	}
	return a.Canonical, nil
}

// RequestMetaForRequest reads RequestMeta from r.Context(), falling back to
// direct non-proxied request fields (RemoteAddr, r.TLS, Host, User-Agent).
func RequestMetaForRequest(r *http.Request) domain.RequestMeta {
	if r == nil {
		return domain.RequestMeta{}
	}
	if m := domain.RequestMetaFrom(r.Context()); m != (domain.RequestMeta{}) {
		return m
	}
	m := domain.RequestMeta{
		HTTPS:     r.TLS != nil,
		UserAgent: r.UserAgent(),
	}
	if addr, err := netx.ParseRemoteAddr(r.RemoteAddr); err == nil {
		m.IP = addr.String()
	}
	if auth, err := normalizeAuthority(r.Host, m.HTTPS); err == nil {
		m.Authority = auth
	}
	return m
}
