package domain

import (
	"crypto/tls"
	"errors"
	"net/http/httptest"
	"testing"
)

func TestNormalizeIP(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"192.0.2.10", "192.0.2.10"},
		{" 192.0.2.10:8443 ", "192.0.2.10"},
		{"2001:0db8::1", "2001:db8::1"},
		{"[2001:0db8::1]:443", "2001:db8::1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"[::ffff:192.0.2.1]:443", "192.0.2.1"},
		{"fe80::1%eth0", ""},
		{"[fe80::1%eth0]:443", ""},
		{"example.com", ""},
		{"", ""},
		{"   ", ""},
	} {
		if got := NormalizeIP(tc.in); got != tc.want {
			t.Errorf("NormalizeIP(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeAuthorityGoldenCorpus(t *testing.T) {
	valid := []struct {
		raw   string
		https bool
		want  string
	}{
		{"Example.COM", true, "example.com"},
		{"  Example.COM:443  ", true, "example.com"},
		{"example.com.:443", true, "example.com"},
		{"example.com:80", true, "example.com:80"},
		{"example.com:80", false, "example.com"},
		{"example.com:443", false, "example.com:443"},
		{"example.com:8443", true, "example.com:8443"},
		{"xn--nxasmq6b.example.", true, "xn--nxasmq6b.example"},
		{"127.0.0.1:443", true, "127.0.0.1"},
		{"127.0.0.1:8080", true, "127.0.0.1:8080"},
		{"[::1]:443", true, "[::1]"},
		{"[::1]:8080", true, "[::1]:8080"},
		{"::1", true, "[::1]"},
		{"2001:0db8::1", true, "[2001:db8::1]"},
		{"[::ffff:127.0.0.1]", true, "127.0.0.1"},
		{"[::ffff:127.0.0.1]:443", true, "127.0.0.1"},
		{"[::ffff:127.0.0.1]:8443", true, "127.0.0.1:8443"},
		{"::ffff:127.0.0.1", false, "127.0.0.1"},
	}
	for _, tc := range valid {
		got, err := NormalizeAuthority(tc.raw, tc.https)
		if err != nil || got != tc.want {
			t.Errorf("NormalizeAuthority(%q, %v) = (%q, %v), want (%q, nil)", tc.raw, tc.https, got, err, tc.want)
			continue
		}
		// Canonicalization must be idempotent.
		again, err := NormalizeAuthority(got, tc.https)
		if err != nil || again != got {
			t.Errorf("NormalizeAuthority not idempotent for %q: (%q, %v)", got, again, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"127.1",
		"0177.0.0.1",
		"0x7f000001",
		"2130706433",
		"127.0.0.1.",
		"[127.0.0.1]",
		"example.123",
		"example.0x1",
		"example.com..",
		".example.com",
		"-bad.example.com",
		"bad-.example.com",
		"example.com:0",
		"example.com:0443",
		"example.com:0080",
		"example.com:65536",
		"example.com:",
		":443",
		"[::1]:0443",
		"[fe80::1%eth0]",
		"fe80::1%eth0",
		"*.example.com",
		"user@example.com",
		"example.com/path",
		"example.com?q=1",
		"example.com#frag",
		"example.com\\evil",
		"a.example.com,b.example.com",
		"bad host.example.com",
		"exämple.com",
		"localho\u017ft",
		"https://example.com",
	}
	for _, raw := range invalid {
		for _, https := range []bool{false, true} {
			if got, err := NormalizeAuthority(raw, https); !errors.Is(err, ErrInvalidAuthority) {
				t.Errorf("NormalizeAuthority(%q, %v) = (%q, %v), want ErrInvalidAuthority", raw, https, got, err)
			}
		}
	}
}

func TestRequestMetaForRequest(t *testing.T) {
	req := httptest.NewRequest("GET", "https://App.Example.Test:443/path", nil)
	req.RemoteAddr = "[::ffff:198.51.100.7]:54321"
	req.Host = "App.Example.Test:443"
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("User-Agent", "FastIAM-Test")

	meta := RequestMetaForRequest(req)
	if meta.IP != "198.51.100.7" || !meta.HTTPS || meta.Authority != "app.example.test" || meta.UserAgent != "FastIAM-Test" {
		t.Fatalf("unexpected RequestMeta: %+v", meta)
	}

	// Malformed host leaves Authority empty (fail-closed).
	badReq := httptest.NewRequest("GET", "https://example.test/", nil)
	badReq.Host = "127.1"
	badReq.TLS = &tls.ConnectionState{}
	if got := RequestMetaForRequest(badReq).Authority; got != "" {
		t.Fatalf("malformed host should produce empty authority, got %q", got)
	}
}
