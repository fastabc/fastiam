package password

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// DefaultPBKDF2Iterations is the default PBKDF2-HMAC-SHA256 work factor (OWASP 2023+).
	DefaultPBKDF2Iterations = 600_000
	// MinPBKDF2Iterations bounds the lowest allowed PBKDF2 work factor for new hashes and verification.
	MinPBKDF2Iterations = 1_000
	// RecommendedMinPBKDF2Iterations is the recommended minimum PBKDF2-HMAC-SHA256 work factor for production hashing.
	RecommendedMinPBKDF2Iterations = 100_000
	// MaxPBKDF2Iterations caps PBKDF2 iterations to prevent CPU DoS on verification.
	MaxPBKDF2Iterations = 2_000_000

	pbkdf2Scheme   = "pbkdf2_sha256"
	pbkdf2SaltSize = 16
	// Canonical encoding of the maximum work factor and fixed-size salt/key.
	maxPBKDF2EncodedLen = len(pbkdf2Scheme) + 3 + 7 + (pbkdf2SaltSize*8+5)/6 + (sha256.Size*8+5)/6
)

// ErrInvalidIterations is returned when PBKDF2Hasher is configured outside [MinPBKDF2Iterations, MaxPBKDF2Iterations].
var ErrInvalidIterations = errors.New("password: pbkdf2 iterations out of allowed range")

// Hasher abstracts password hashing, constant-time verification, and rehash detection.
type Hasher interface {
	Scheme() string
	Hash(password string) (string, error)
	Verify(password, encoded string) bool
	NeedsRehash(encoded string) bool
}

// PBKDF2Hasher implements Hasher using Go stdlib crypto/pbkdf2 with HMAC-SHA256.
type PBKDF2Hasher struct {
	Iterations int
}

// DefaultHasher returns a PBKDF2Hasher configured with DefaultPBKDF2Iterations (600,000).
func DefaultHasher() Hasher {
	return PBKDF2Hasher{Iterations: DefaultPBKDF2Iterations}
}

// Scheme returns the identifier prefix for PBKDF2-HMAC-SHA256 hashes.
func (PBKDF2Hasher) Scheme() string { return pbkdf2Scheme }

func (h PBKDF2Hasher) effectiveIterations() (int, error) {
	iters := h.Iterations
	if iters == 0 {
		iters = DefaultPBKDF2Iterations
	}
	if iters < MinPBKDF2Iterations || iters > MaxPBKDF2Iterations {
		return 0, fmt.Errorf("%w: %d", ErrInvalidIterations, iters)
	}
	return iters, nil
}

// Hash derives a salted PBKDF2-HMAC-SHA256 hash encoded as:
// pbkdf2_sha256$<iterations>$<rawStdBase64(salt)>$<rawStdBase64(dk)>.
func (h PBKDF2Hasher) Hash(password string) (string, error) {
	if password == "" || len(password) > MaxPasswordBytes {
		return "", fmt.Errorf("%w: length must be 1..%d bytes", ErrInvalidPassword, MaxPasswordBytes)
	}
	iters, err := h.effectiveIterations()
	if err != nil {
		return "", err
	}
	salt := make([]byte, pbkdf2SaltSize)
	defer clear(salt)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, iters, sha256.Size)
	if err != nil {
		return "", err
	}
	defer clear(dk)
	return fmt.Sprintf("%s$%d$%s$%s",
		pbkdf2Scheme,
		iters,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// Verify checks password against an encoded PBKDF2-HMAC-SHA256 hash in constant time.
func (h PBKDF2Hasher) Verify(password, encoded string) bool {
	if password == "" || len(password) > MaxPasswordBytes {
		return false
	}
	iters, salt, want, ok := parsePBKDF2Hash(encoded)
	if !ok {
		return false
	}
	defer clear(salt)
	defer clear(want)
	got, err := pbkdf2.Key(sha256.New, password, salt, iters, len(want))
	if err != nil {
		return false
	}
	defer clear(got)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// NeedsRehash reports whether encoded is malformed or uses fewer iterations than h.
func (h PBKDF2Hasher) NeedsRehash(encoded string) bool {
	target, err := h.effectiveIterations()
	if err != nil {
		return true
	}
	iters, salt, dk, ok := parsePBKDF2Hash(encoded)
	defer clear(salt)
	defer clear(dk)
	if !ok {
		return true
	}
	return iters < target
}

func parsePBKDF2Hash(encoded string) (iters int, salt, dk []byte, ok bool) {
	if len(encoded) > maxPBKDF2EncodedLen {
		return 0, nil, nil, false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != pbkdf2Scheme {
		return 0, nil, nil, false
	}
	parsedIters, err := strconv.Atoi(parts[1])
	if err != nil || strconv.Itoa(parsedIters) != parts[1] {
		return 0, nil, nil, false
	}
	if parsedIters < MinPBKDF2Iterations || parsedIters > MaxPBKDF2Iterations {
		return 0, nil, nil, false
	}
	encoding := base64.RawStdEncoding.Strict()
	if len(parts[2]) != encoding.EncodedLen(pbkdf2SaltSize) || len(parts[3]) != encoding.EncodedLen(sha256.Size) {
		return 0, nil, nil, false
	}
	salt, err = encoding.DecodeString(parts[2])
	if err != nil || len(salt) != pbkdf2SaltSize {
		clear(salt)
		return 0, nil, nil, false
	}
	dk, err = encoding.DecodeString(parts[3])
	if err != nil || len(dk) != sha256.Size {
		clear(salt)
		clear(dk)
		return 0, nil, nil, false
	}
	return parsedIters, salt, dk, true
}

// CompositeHasher writes new hashes with Primary while verifying against both Primary
// and legacy VerifyOnly hashers for zero-reset password migrations.
type CompositeHasher struct {
	Primary       Hasher
	VerifyOnly    []Hasher
	RehashOnLogin bool
}

// Scheme returns Primary's scheme.
func (c CompositeHasher) Scheme() string {
	if c.Primary == nil {
		return ""
	}
	return c.Primary.Scheme()
}

// Hash hashes password using Primary.
func (c CompositeHasher) Hash(password string) (string, error) {
	if c.Primary == nil {
		return "", errors.New("password: composite hasher missing primary")
	}
	return c.Primary.Hash(password)
}

func matchesScheme(encoded string, h Hasher) bool {
	if h == nil {
		return false
	}
	scheme := h.Scheme()
	if scheme == "" {
		return false
	}
	return strings.HasPrefix(encoded, scheme+"$") || strings.HasPrefix(encoded, "$"+scheme+"$")
}

// Verify checks password against the matching scheme hasher (Primary or VerifyOnly).
func (c CompositeHasher) Verify(password, encoded string) bool {
	if encoded == "" {
		return false
	}
	if c.Primary != nil && matchesScheme(encoded, c.Primary) {
		return c.Primary.Verify(password, encoded)
	}
	for _, h := range c.VerifyOnly {
		if matchesScheme(encoded, h) {
			return h.Verify(password, encoded)
		}
	}
	return false
}

// NeedsRehash reports whether encoded does not use Primary's scheme or Primary reports it needs rehashing.
func (c CompositeHasher) NeedsRehash(encoded string) bool {
	if c.Primary == nil {
		return false
	}
	if !matchesScheme(encoded, c.Primary) {
		return true
	}
	return c.Primary.NeedsRehash(encoded)
}

// ShouldRehashOnLogin reports whether successful logins should upgrade encoded in place.
func (c CompositeHasher) ShouldRehashOnLogin(encoded string) bool {
	return c.RehashOnLogin && c.NeedsRehash(encoded)
}
