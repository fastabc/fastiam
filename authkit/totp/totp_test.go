package totp

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestTOTPGenerateRFCVectorsSkewAndFormatting(t *testing.T) {
	s1, err1 := GenerateSecret()
	s2, err2 := GenerateSecret()
	if err1 != nil || err2 != nil || len(s1) != 32 || s1 == s2 {
		t.Fatalf("GenerateSecret: %v %v", err1, err2)
	}
	uri := BuildOTPAuthURI("", "alice@example.test", s1)
	if parsed, err := url.Parse(uri); err != nil || !strings.HasPrefix(uri, "otpauth://totp/") ||
		parsed.Query().Get("issuer") != DefaultIssuer || parsed.Query().Get("secret") != s1 ||
		parsed.Query().Get("algorithm") != "SHA1" || parsed.Query().Get("digits") != "6" || parsed.Query().Get("period") != "30" {
		t.Fatalf("OTPAuthURI: %s err=%v", uri, err)
	}

	const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for _, tc := range []struct {
		unix int64
		want string
	}{{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"}, {1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"}} {
		ts := time.Unix(tc.unix, 0).UTC()
		if got, err := GenerateCode(rfcSecret, ts); err != nil || got != tc.want || !Verify(rfcSecret, tc.want, ts) {
			t.Fatalf("RFC6238(%d): got=%s want=%s err=%v", tc.unix, got, tc.want, err)
		}
	}

	now := time.Unix(1_760_000_010, 0).UTC()
	baseStep := now.Unix() / PeriodSeconds
	prev, _ := GenerateCode(s1, now.Add(-30*time.Second))
	curr, _ := GenerateCode(s1, now)
	next, _ := GenerateCode(s1, now.Add(30*time.Second))
	tooOld, _ := GenerateCode(s1, now.Add(-60*time.Second))
	tooNew, _ := GenerateCode(s1, now.Add(60*time.Second))

	for _, tc := range []struct {
		code string
		step int64
	}{{prev, baseStep - 1}, {curr, baseStep}, {next, baseStep + 1}} {
		if step, ok := VerifyStep(s1, tc.code, now); !ok || step != tc.step {
			t.Fatalf("VerifyStep(%s) = (%d,%v) want %d", tc.code, step, ok, tc.step)
		}
	}
	if !Verify(strings.ToLower(s1[:8]+" "+s1[8:16]+"-"+s1[16:]+"===="), " "+curr+" ", now) {
		t.Fatal("formatted secret/code failed")
	}
	for _, far := range []string{tooOld, tooNew} {
		if far != prev && far != curr && far != next && Verify(s1, far, now) {
			t.Fatalf("±2 step code accepted: %s", far)
		}
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12345a"} {
		if Verify(s1, bad, now) {
			t.Errorf("bad code accepted: %q", bad)
		}
	}
	for _, bad := range []string{"", "   ", "not!valid!base32"} {
		if _, err := GenerateCode(bad, now); !errors.Is(err, ErrInvalidSecret) || Verify(bad, curr, now) {
			t.Errorf("bad secret %q: %v", bad, err)
		}
	}
	if _, err := GenerateCode(s1, time.Unix(-10, 0)); err == nil || Verify(s1, curr, time.Unix(-10, 0)) {
		t.Fatal("pre-epoch timestamp accepted")
	}
	codes, err := GenerateRecoveryCodes(8)
	if err != nil || len(codes) != 8 || len(codes[0]) != 9 || codes[0][4] != '-' {
		t.Fatalf("GenerateRecoveryCodes: %v %v", codes, err)
	}
}
