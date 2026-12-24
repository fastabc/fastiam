package domain

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/fastabc/fastkit/netx"
)

// ErrInvalidAuthority is returned when an HTTP Host or authority string is malformed.
var ErrInvalidAuthority = errors.New("domain: invalid authority")

// RequestMeta carries normalized request origin and transport metadata without
// tying domain services to any HTTP framework or proxy configuration package.
type RequestMeta struct {
	IP        string
	HTTPS     bool
	Authority string
	UserAgent string
	RequestID string
}

type requestMetaContextKey struct{}

// WithRequestMeta attaches normalized request metadata to ctx.
func WithRequestMeta(ctx context.Context, m RequestMeta) context.Context {
	return context.WithValue(ctx, requestMetaContextKey{}, m)
}

// RequestMetaFrom returns metadata stored in ctx, or the zero value.
func RequestMetaFrom(ctx context.Context) RequestMeta {
	if ctx == nil {
		return RequestMeta{}
	}
	m, _ := ctx.Value(requestMetaContextKey{}).(RequestMeta)
	return m
}

// RequestMetaForRequest reads RequestMeta from r.Context(), falling back to
// direct non-proxied request fields (RemoteAddr, r.TLS, Host, User-Agent).
func RequestMetaForRequest(r *http.Request) RequestMeta {
	if r == nil {
		return RequestMeta{}
	}
	if m, ok := r.Context().Value(requestMetaContextKey{}).(RequestMeta); ok {
		return m
	}
	m := RequestMeta{
		IP:        NormalizeIP(r.RemoteAddr),
		HTTPS:     r.TLS != nil,
		UserAgent: r.UserAgent(),
	}
	if auth, err := NormalizeAuthority(r.Host, m.HTTPS); err == nil {
		m.Authority = auth
	}
	return m
}

// NormalizeIP parses a bare IP or host:port string, rejects zoned IPv6 addresses,
// unmaps IPv4-mapped IPv6 literals, and returns the canonical string or "".
func NormalizeIP(address string) string {
	ip, err := netx.ParseRemoteAddr(address)
	if err != nil {
		return ""
	}
	return ip.String()
}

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
