package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultIssuer is used when no issuer is provided to BuildOTPAuthURI.
	DefaultIssuer = "FastIAM"
	// Digits is the number of decimal digits in a generated TOTP code.
	Digits = 6
	// PeriodSeconds is the RFC 6238 time-step size in seconds.
	PeriodSeconds = 30
	// MinSecretBytes enforces the RFC 4226 §4 minimum 128-bit secret length.
	MinSecretBytes = 16
	// SecretBytes is the entropy length (160 bits) for newly generated TOTP secrets.
	SecretBytes = 20
)

// ErrInvalidSecret is returned when a Base32 TOTP secret cannot be decoded or is empty.
var ErrInvalidSecret = errors.New("totp: invalid base32 secret")

// GenerateSecret returns a random 160-bit Base32 secret (no padding).
func GenerateSecret() (string, error) {
	b := make([]byte, SecretBytes)
	defer clear(b)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// BuildOTPAuthURI builds a standard otpauth://totp/... URI for QR provisioning.
func BuildOTPAuthURI(issuer, accountName, secret string) string {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		issuer = DefaultIssuer
	}
	accountName = strings.TrimSpace(accountName)
	cleanSecret := normalizeSecret(secret)

	label := url.PathEscape(issuer + ":" + accountName)
	q := url.Values{}
	q.Set("secret", cleanSecret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// FormatSecretGrouped normalizes a Base32 TOTP secret into 4-character space-separated groups.
func FormatSecretGrouped(secret string) string {
	clean := normalizeSecret(secret)
	if len(clean) <= 4 {
		return clean
	}
	var b strings.Builder
	b.Grow(len(clean) + (len(clean)-1)/4)
	for i := 0; i < len(clean); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		end := i + 4
		if end > len(clean) {
			end = len(clean)
		}
		b.WriteString(clean[i:end])
	}
	return b.String()
}

// GenerateCode computes the 6-digit RFC 6238 HMAC-SHA1 TOTP code for secret at time t.
func GenerateCode(secret string, t time.Time) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	unix := t.UTC().Unix()
	if unix < 0 {
		return "", errors.New("totp: timestamp before unix epoch")
	}
	return codeForStep(key, uint64(unix/PeriodSeconds)), nil
}

// Verify validates a 6-digit RFC 6238 TOTP code at time now (±1 step skew, constant time).
func Verify(secret, code string, now time.Time) bool {
	_, ok := VerifyStep(secret, code, now)
	return ok
}

// VerifyStep validates code like Verify and returns the matched 30-second step counter
// so callers can enforce single-use replay protection over the 90-second window.
func VerifyStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if !isSixDigits(code) {
		return 0, false
	}
	key, err := decodeSecret(secret)
	if err != nil {
		return 0, false
	}
	unix := now.UTC().Unix()
	if unix < 0 {
		return 0, false
	}
	baseStep := unix / PeriodSeconds
	codeBytes := []byte(code)

	var matched int
	var matchedStep int64
	for _, offset := range [3]int64{-1, 0, 1} {
		step := baseStep + offset
		if step < 0 {
			continue
		}
		expected := codeForStep(key, uint64(step))
		eq := subtle.ConstantTimeCompare([]byte(expected), codeBytes)
		if eq == 1 && matched == 0 {
			matched = 1
			matchedStep = step
		}
	}
	return matchedStep, matched == 1
}

// GenerateRecoveryCodes returns count distinct cryptographically random recovery codes formatted XXXX-XXXX.
func GenerateRecoveryCodes(count int) ([]string, error) {
	if count <= 0 {
		return nil, nil
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	codes := make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	buf := make([]byte, 8)
	defer clear(buf)
	for len(codes) < count {
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		var out [9]byte
		for j := 0; j < 4; j++ {
			out[j] = alphabet[int(buf[j])%len(alphabet)]
		}
		out[4] = '-'
		for j := 4; j < 8; j++ {
			out[j+1] = alphabet[int(buf[j])%len(alphabet)]
		}
		code := string(out[:])
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		codes = append(codes, code)
	}
	return codes, nil
}

// NormalizeSecret strips formatting spaces, dashes, and padding from a Base32 TOTP secret.
func NormalizeSecret(secret string) string {
	s := strings.ToUpper(strings.TrimSpace(secret))
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.TrimRight(s, "=")
	return s
}

// NormalizeRecoveryCode normalizes a user-submitted recovery code into uppercase alphanumeric form.
func NormalizeRecoveryCode(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

func normalizeSecret(secret string) string {
	return NormalizeSecret(secret)
}

func decodeSecret(secret string) ([]byte, error) {
	clean := NormalizeSecret(secret)
	if clean == "" {
		return nil, ErrInvalidSecret
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSecret, err)
	}
	if len(key) < MinSecretBytes {
		clear(key)
		return nil, fmt.Errorf("%w: secret too short (%d bytes, min %d)", ErrInvalidSecret, len(key), MinSecretBytes)
	}
	return key, nil
}

func codeForStep(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1_000_000)
}

func isSixDigits(s string) bool {
	if len(s) != Digits {
		return false
	}
	for i := 0; i < Digits; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
