package domain

import "testing"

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
