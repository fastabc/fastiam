package password

import (
	"errors"
	"strings"

	"github.com/fastabc/fastkit/cryptox"
)

const (
	// MinSigningKeyBytes is the minimum secret length accepted by TokenRing.
	MinSigningKeyBytes = cryptox.MinSigningKeyBytes
	// MaxPreviousSigningKeys limits retired verification keys kept active concurrently.
	MaxPreviousSigningKeys = cryptox.MaxPreviousSigningKeys
)

var (
	// ErrInvalidKeyConfig indicates malformed key identifiers, duplicate IDs, or short signing secrets.
	ErrInvalidKeyConfig = cryptox.ErrInvalidKeyConfig
	// ErrInvalidToken indicates a syntactically invalid token, prefix, or domain.
	ErrInvalidToken = cryptox.ErrInvalidToken
	// ErrUnknownKeyID indicates the token references a key ID not present in the TokenRing.
	ErrUnknownKeyID = cryptox.ErrUnknownKeyID
)

// TokenRing aliases fastkit/cryptox.TokenRing so HMAC key rotation lives in one foundation package.
type TokenRing = cryptox.TokenRing

// NewTokenRing constructs an immutable TokenRing via fastkit/cryptox.
func NewTokenRing(activeKeyID string, activeSecret []byte, previousKeys map[string][]byte) (*TokenRing, error) {
	return cryptox.NewTokenRing(activeKeyID, activeSecret, previousKeys)
}

// Domain builds an unambiguous length-prefixed HMAC domain separation string via fastkit/cryptox.
func Domain(parts ...string) string {
	return cryptox.Domain(parts...)
}

// ExtractKeyID parses the public keyID from a token matching prefix without validating keys.
func ExtractKeyID(prefix, raw string) (string, bool) {
	return cryptox.ExtractKeyID(prefix, raw)
}

// DomainTokenPolicy holds IAM-specific token prefix and realm domain conventions atop fastkit/cryptox.TokenRing.
type DomainTokenPolicy struct {
	Ring               *TokenRing
	SessionTokenPrefix string // default: "iam_sess_"
	PATTokenPrefix     string // default: "iam_pat_"
	MachineTokenPrefix string // default: "iam_m2m_"
	ClientSecretPrefix string // default: "iam_csec_"
	InviteTokenPrefix  string // default: "iam_inv_"
	ResetTokenPrefix   string // default: "iam_rst_"
}

// Normalize fills default prefixes without mutating the receiver.
func (p DomainTokenPolicy) Normalize() DomainTokenPolicy {
	if p.SessionTokenPrefix == "" {
		p.SessionTokenPrefix = "iam_sess_"
	}
	if p.PATTokenPrefix == "" {
		p.PATTokenPrefix = "iam_pat_"
	}
	if p.MachineTokenPrefix == "" {
		p.MachineTokenPrefix = "iam_m2m_"
	}
	if p.ClientSecretPrefix == "" {
		p.ClientSecretPrefix = "iam_csec_"
	}
	if p.InviteTokenPrefix == "" {
		p.InviteTokenPrefix = "iam_inv_"
	}
	if p.ResetTokenPrefix == "" {
		p.ResetTokenPrefix = "iam_rst_"
	}
	return p
}

// SessionPrefix returns the realm-scoped session prefix (`<SessionTokenPrefix><realmID>_`).
func (p DomainTokenPolicy) SessionPrefix(realmID string) string {
	return p.Normalize().SessionTokenPrefix + strings.TrimSpace(realmID) + "_"
}

// SessionDomain returns the canonical HMAC domain string for realm sessions.
func (DomainTokenPolicy) SessionDomain(realmID string) string {
	return Domain("realm", strings.TrimSpace(realmID), "kind", "session")
}

// IssueSession mints a realm-isolated session token and its domain-separated HMAC digest.
func (p DomainTokenPolicy) IssueSession(realmID string) (raw, digest string, err error) {
	if p.Ring == nil {
		return "", "", errors.New("password: nil token ring")
	}
	return p.Ring.Issue(p.SessionPrefix(realmID), p.SessionDomain(realmID))
}

// HashSession hashes a raw session token strictly under realmID's prefix and HMAC domain.
func (p DomainTokenPolicy) HashSession(realmID, raw string) (string, error) {
	if p.Ring == nil {
		return "", errors.New("password: nil token ring")
	}
	return p.Ring.Hash(p.SessionPrefix(realmID), p.SessionDomain(realmID), raw)
}

// PATPrefix returns the PAT token prefix.
func (p DomainTokenPolicy) PATPrefix() string { return p.Normalize().PATTokenPrefix }

// PATDomain returns the canonical HMAC domain for personal access tokens.
func (DomainTokenPolicy) PATDomain() string { return Domain("kind", "pat") }

// IssuePAT mints a personal access token and its digest.
func (p DomainTokenPolicy) IssuePAT() (raw, digest string, err error) {
	if p.Ring == nil {
		return "", "", errors.New("password: nil token ring")
	}
	return p.Ring.Issue(p.PATPrefix(), p.PATDomain())
}

// HashPAT hashes a raw PAT under the PAT prefix and HMAC domain.
func (p DomainTokenPolicy) HashPAT(raw string) (string, error) {
	if p.Ring == nil {
		return "", errors.New("password: nil token ring")
	}
	return p.Ring.Hash(p.PATPrefix(), p.PATDomain(), raw)
}
