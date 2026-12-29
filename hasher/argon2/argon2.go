// Package argon2 provides an Argon2id password.Hasher using the standard PHC string format
// ($argon2id$v=19$m=<mem>,t=<time>,p=<threads>$<salt>$<hash>).
package argon2

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/fastabc/fastiam/authkit/password"
	xargon2 "golang.org/x/crypto/argon2"
)

const (
	scheme = "argon2id"

	minMemoryKiB = 8 * 1024
	maxMemoryKiB = 512 * 1024
	minTime      = 1
	maxTime      = 16
	minThreads   = 1
	maxThreads   = 16
	minSaltLen   = 8
	maxSaltLen   = 64
	minKeyLen    = 16
	maxKeyLen    = 64
	// Bound parsing before splitting or decoding; maximum canonical PHC is
	// far below 256 bytes with the salt, key, and cost bounds above.
	maxPHCLen = 256
)

// ErrInvalidParams indicates Argon2id parameters outside safe bounds.
var ErrInvalidParams = errors.New("argon2: invalid parameters")

// Params configures Argon2id derivation costs.
type Params struct {
	Memory  uint32 // KiB (default: 65536 = 64 MiB)
	Time    uint32 // iterations (default: 3)
	Threads uint8  // parallelism (default: 2)
	SaltLen uint32 // bytes (default: 16)
	KeyLen  uint32 // bytes (default: 32)
}

// DefaultParams returns recommended interactive Argon2id parameters.
func DefaultParams() Params {
	return Params{
		Memory:  64 * 1024,
		Time:    3,
		Threads: 2,
		SaltLen: 16,
		KeyLen:  32,
	}
}

func (p Params) withDefaults() Params {
	def := DefaultParams()
	if p.Memory == 0 {
		p.Memory = def.Memory
	}
	if p.Time == 0 {
		p.Time = def.Time
	}
	if p.Threads == 0 {
		p.Threads = def.Threads
	}
	if p.SaltLen == 0 {
		p.SaltLen = def.SaltLen
	}
	if p.KeyLen == 0 {
		p.KeyLen = def.KeyLen
	}
	return p
}

func (p Params) validate() error {
	if p.Memory < minMemoryKiB || p.Memory > maxMemoryKiB {
		return fmt.Errorf("%w: memory %d KiB out of [%d, %d]", ErrInvalidParams, p.Memory, minMemoryKiB, maxMemoryKiB)
	}
	if p.Time < minTime || p.Time > maxTime {
		return fmt.Errorf("%w: time %d out of [%d, %d]", ErrInvalidParams, p.Time, minTime, maxTime)
	}
	if p.Threads < minThreads || p.Threads > maxThreads {
		return fmt.Errorf("%w: threads %d out of [%d, %d]", ErrInvalidParams, p.Threads, minThreads, maxThreads)
	}
	if p.SaltLen < minSaltLen || p.SaltLen > maxSaltLen {
		return fmt.Errorf("%w: salt length %d out of [%d, %d]", ErrInvalidParams, p.SaltLen, minSaltLen, maxSaltLen)
	}
	if p.KeyLen < minKeyLen || p.KeyLen > maxKeyLen {
		return fmt.Errorf("%w: key length %d out of [%d, %d]", ErrInvalidParams, p.KeyLen, minKeyLen, maxKeyLen)
	}
	return nil
}

// Hasher implements password.Hasher using Argon2id PHC strings.
type Hasher struct {
	params Params
}

var _ password.Hasher = (*Hasher)(nil)

// New constructs a validated Argon2id Hasher (zero fields receive DefaultParams).
func New(params Params) (*Hasher, error) {
	p := params.withDefaults()
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &Hasher{params: p}, nil
}

// Scheme returns "argon2id".
func (*Hasher) Scheme() string { return scheme }

// Hash derives an Argon2id PHC string with a fresh cryptographic salt.
func (h *Hasher) Hash(pw string) (string, error) {
	if h == nil || h.params.validate() != nil {
		return "", ErrInvalidParams
	}
	if pw == "" || len(pw) > password.MaxPasswordBytes {
		return "", fmt.Errorf("%w: password length must be in [1, %d]", password.ErrInvalidPassword, password.MaxPasswordBytes)
	}
	p := h.params
	salt := make([]byte, int(p.SaltLen))
	defer clear(salt)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := xargon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	defer clear(key)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		xargon2.Version,
		p.Memory,
		p.Time,
		p.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// Verify compares pw against an Argon2id PHC string in constant time.
func (h *Hasher) Verify(pw, encoded string) bool {
	if h == nil || h.params.validate() != nil {
		return false
	}
	if pw == "" || len(pw) > password.MaxPasswordBytes || encoded == "" {
		return false
	}
	p, salt, want, ok := parsePHC(encoded)
	if !ok {
		return false
	}
	defer clear(salt)
	defer clear(want)
	got := xargon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, uint32(len(want)))
	defer clear(got)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// NeedsRehash reports whether encoded is invalid or weaker than h's configured parameters.
func (h *Hasher) NeedsRehash(encoded string) bool {
	if h == nil || h.params.validate() != nil {
		return true
	}
	p, salt, want, ok := parsePHC(encoded)
	defer clear(salt)
	defer clear(want)
	if !ok {
		return true
	}
	return p.Memory < h.params.Memory || p.Time < h.params.Time || p.Threads != h.params.Threads || p.SaltLen < h.params.SaltLen || uint32(len(want)) != h.params.KeyLen
}

func parsePHC(encoded string) (Params, []byte, []byte, bool) {
	if len(encoded) > maxPHCLen {
		return Params{}, nil, nil, false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != scheme || parts[2] != "v="+strconv.Itoa(xargon2.Version) {
		return Params{}, nil, nil, false
	}
	costs := strings.Split(parts[3], ",")
	prefixes := [...]string{"m=", "t=", "p="}
	if len(costs) != len(prefixes) {
		return Params{}, nil, nil, false
	}
	var values [3]uint64
	for i, prefix := range prefixes {
		raw, ok := strings.CutPrefix(costs[i], prefix)
		n, err := strconv.ParseUint(raw, 10, 32)
		if !ok || err != nil || strconv.FormatUint(n, 10) != raw {
			return Params{}, nil, nil, false
		}
		values[i] = n
	}
	if values[2] > maxThreads {
		return Params{}, nil, nil, false
	}
	encoding := base64.RawStdEncoding.Strict()
	salt, err := encoding.DecodeString(parts[4])
	if err != nil || encoding.EncodedLen(len(salt)) != len(parts[4]) {
		clear(salt)
		return Params{}, nil, nil, false
	}
	key, err := encoding.DecodeString(parts[5])
	if err != nil || encoding.EncodedLen(len(key)) != len(parts[5]) {
		clear(salt)
		clear(key)
		return Params{}, nil, nil, false
	}
	p := Params{Memory: uint32(values[0]), Time: uint32(values[1]), Threads: uint8(values[2]), SaltLen: uint32(len(salt)), KeyLen: uint32(len(key))}
	if p.validate() != nil {
		clear(salt)
		clear(key)
		return Params{}, nil, nil, false
	}
	return p, salt, key, true
}
