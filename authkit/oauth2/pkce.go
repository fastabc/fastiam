package oauth2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"

	"github.com/fastabc/fastkit/cryptox"
)

const (
	// PKCEChallengeMethodS256 is the RFC 7636 SHA-256 PKCE code challenge method.
	PKCEChallengeMethodS256 = "S256"

	pkceVerifierBytes = 32
	stateTokenBytes   = 32
	nonceTokenBytes   = 32
)

// PKCE holds an RFC 7636 S256 verifier and its corresponding challenge.
type PKCE struct {
	Verifier  string `json:"verifier"`
	Challenge string `json:"challenge"`
	Method    string `json:"method"`
}

// GeneratePKCE creates a cryptographically random RFC 7636 S256 PKCE pair.
func GeneratePKCE() (PKCE, error) {
	verifier, err := RandomToken(pkceVerifierBytes)
	if err != nil {
		return PKCE{}, err
	}
	return PKCE{
		Verifier:  verifier,
		Challenge: ComputePKCEChallenge(verifier),
		Method:    PKCEChallengeMethodS256,
	}, nil
}

// ComputePKCEChallenge computes the Base64URL-encoded SHA-256 challenge for verifier.
func ComputePKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ValidPKCEVerifier reports whether verifier conforms to RFC 7636 §4.1
// (43..128 unreserved URI characters: ALPHA / DIGIT / "-" / "." / "_" / "~").
func ValidPKCEVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		c := verifier[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	return true
}

// VerifyPKCE verifies an RFC 7636 S256 verifier against an expected challenge in constant time.
func VerifyPKCE(verifier, challenge string) bool {
	if !ValidPKCEVerifier(verifier) || len(challenge) == 0 {
		return false
	}
	got := ComputePKCEChallenge(verifier)
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

// GenerateState generates a 256-bit cryptographically random OAuth2 CSRF state value.
func GenerateState() (string, error) {
	return RandomToken(stateTokenBytes)
}

// GenerateNonce generates a 256-bit cryptographically random OIDC nonce value.
func GenerateNonce() (string, error) {
	return RandomToken(nonceTokenBytes)
}

// RandomToken returns nBytes of cryptographic randomness encoded with Base64 RawURL.
func RandomToken(nBytes int) (string, error) {
	if nBytes <= 0 {
		return "", errors.New("oauth2: random token byte length must be positive")
	}
	return cryptox.RandomBase64URL(nBytes)
}
