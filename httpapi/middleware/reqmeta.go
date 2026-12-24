package middleware

import (
	"errors"
	"net/http"
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastkit/netx"
)

// ErrInvalidAuthority is returned when an HTTP Host or authority string is malformed.
var ErrInvalidAuthority = errors.New("middleware: invalid authority")

// NormalizeAuthority canonicalizes an ASCII HTTP host[:port] via fastkit/netx,
// stripping a single trailing DNS dot and default ports (80 for HTTP, 443 for HTTPS).
func NormalizeAuthority(raw string, https bool) (string, error) {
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
		return "", ErrInvalidAuthority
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
		IP:        domain.NormalizeIP(r.RemoteAddr),
		HTTPS:     r.TLS != nil,
		UserAgent: r.UserAgent(),
	}
	if auth, err := NormalizeAuthority(r.Host, m.HTTPS); err == nil {
		m.Authority = auth
	}
	return m
}
