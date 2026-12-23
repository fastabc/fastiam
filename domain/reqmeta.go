package domain

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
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
	s := strings.TrimSpace(address)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return ""
	}
	return ip.Unmap().String()
}

// NormalizeAuthority canonicalizes an ASCII HTTP host[:port] using only the
// standard library, stripping a single trailing DNS dot and default ports
// (80 for HTTP, 443 for HTTPS).
func NormalizeAuthority(raw string, https bool) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 260 {
		return "", ErrInvalidAuthority
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x20 || b >= 0x7f || b == ',' || b == '/' || b == '@' || b == '\\' || b == '?' || b == '#' {
			return "", ErrInvalidAuthority
		}
	}
	host, port, err := splitHostOptionalPort(s)
	if err != nil {
		return "", ErrInvalidAuthority
	}
	if port != "" {
		pNum, err := strconv.Atoi(port)
		if err != nil || pNum < 1 || pNum > 65535 || strconv.Itoa(pNum) != port {
			return "", ErrInvalidAuthority
		}
		if (https && pNum == 443) || (!https && pNum == 80) {
			port = ""
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", ErrInvalidAuthority
		}
		norm := ip.Unmap()
		if port != "" {
			return net.JoinHostPort(norm.String(), port), nil
		}
		if norm.Is6() {
			return "[" + norm.String() + "]", nil
		}
		return norm.String(), nil
	}
	asciiHost, err := normalizeASCIIHost(host)
	if err != nil {
		return "", ErrInvalidAuthority
	}
	if port != "" {
		return net.JoinHostPort(asciiHost, port), nil
	}
	return asciiHost, nil
}

func splitHostOptionalPort(s string) (host, port string, err error) {
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", "", ErrInvalidAuthority
		}
		host = s[1:end]
		rest := s[end+1:]
		if rest == "" {
			return host, "", nil
		}
		if !strings.HasPrefix(rest, ":") || len(rest) == 1 {
			return "", "", ErrInvalidAuthority
		}
		return host, rest[1:], nil
	}
	switch strings.Count(s, ":") {
	case 0:
		return s, "", nil
	case 1:
		idx := strings.IndexByte(s, ':')
		if idx == 0 || idx == len(s)-1 {
			return "", "", ErrInvalidAuthority
		}
		return s[:idx], s[idx+1:], nil
	default:
		if _, err := netip.ParseAddr(s); err == nil {
			return s, "", nil
		}
		return "", "", ErrInvalidAuthority
	}
}

func normalizeASCIIHost(host string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" || len(h) > 253 || strings.HasSuffix(h, ".") {
		return "", ErrInvalidAuthority
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalidAuthority
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", ErrInvalidAuthority
			}
		}
	}
	return h, nil
}
