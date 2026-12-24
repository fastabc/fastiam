package iam

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/fastabc/fastiam/audit"
	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/coord"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastkit/cryptox"
)

var (
	// Realm errors.
	ErrInvalidRealm         = errors.New("iam: invalid realm configuration")
	ErrRealmNotFound        = errors.New("iam: realm not found")
	ErrRealmDisabled        = errors.New("iam: realm is disabled")
	ErrSystemRealmImmutable = errors.New("iam: system realm cannot be deleted or disabled")
	ErrInvalidBoundary      = errors.New("iam: invalid realm permission boundary")
	ErrRealmMismatch        = errors.New("iam: credential does not belong to this realm")

	// Client & OIDC Server errors.
	ErrInvalidClient        = errors.New("iam: invalid client configuration")
	ErrClientNotFound       = errors.New("iam: client not found")
	ErrClientDisabled       = errors.New("iam: client is disabled")
	ErrInvalidRedirectURI   = errors.New("iam: invalid redirect_uri")
	ErrInvalidSPIFFEURI     = errors.New("iam: invalid workload_spiffe_uri")
	ErrInvalidClientSecret  = errors.New("iam: invalid client credentials")
	ErrPKCERequired         = errors.New("iam: S256 PKCE code challenge is required")
	ErrInvalidCodeVerifier  = errors.New("iam: invalid PKCE code_verifier")
	ErrInvalidGrant         = errors.New("iam: invalid or expired authorization grant")
	ErrInvalidScope         = errors.New("iam: invalid oauth scope")
	ErrUnsupportedGrantType = errors.New("iam: unsupported grant_type")
	ErrInvalidAccessToken   = errors.New("iam: invalid or expired oauth access token")

	// Identity provider errors.
	ErrInvalidIdP  = errors.New("iam: invalid identity provider configuration")
	ErrIdPNotFound = errors.New("iam: identity provider not found")
	ErrIdPDisabled = errors.New("iam: identity provider is disabled")

	// Authentication & credential errors.
	ErrInvalidCredentials     = errors.New("iam: invalid credentials")
	ErrAccountInactive        = errors.New("iam: account is not active")
	ErrAccountLocked          = errors.New("iam: account is locked")
	ErrAccountExpired         = errors.New("iam: account has expired")
	ErrLocalPasswordDisabled  = errors.New("iam: password authentication is disabled for this realm")
	ErrRegistrationDisabled   = errors.New("iam: self-registration is disabled for this realm")
	ErrInvalidPassword        = errors.New("iam: password does not meet policy requirements")
	ErrRateLimited            = errors.New("iam: too many authentication attempts")
	ErrUnauthorized           = errors.New("iam: unauthorized")
	ErrSessionExpired         = errors.New("iam: session expired or revoked")
	ErrSessionBindingMismatch = errors.New("iam: session binding key mismatch")
	ErrTokenExpired           = errors.New("iam: token expired or revoked")
	ErrInvalidToken           = errors.New("iam: invalid token or credential parameters")

	// MFA errors.
	ErrTOTPRequired           = errors.New("iam: totp code required")
	ErrTOTPEnrollmentRequired = errors.New("iam: totp mfa must be enabled on your account before performing this action")
	ErrInvalidTOTP            = errors.New("iam: invalid totp code")
	ErrTOTPReplayed           = errors.New("iam: totp code already used")
	ErrMFADisabled            = errors.New("iam: mfa is disabled for this realm")
	ErrMFARequired            = errors.New("iam: mfa is required by realm policy")

	// OAuth RP errors.
	ErrOAuthInvalidState             = errors.New("iam: invalid or expired oauth state")
	ErrEmailLinkConfirmationRequired = errors.New("iam: sign in and confirm account link")
	ErrOAuthDomainDenied             = errors.New("iam: email domain is not allowed")
	ErrOAuthUserNotFound             = errors.New("iam: account not found and auto-registration is disabled")
	ErrOAuthIdentityAlreadyLinked    = errors.New("iam: external identity is already linked to another account")
	ErrOAuthProviderAlreadyLinked    = errors.New("iam: account already has a linked identity for this provider")
	ErrCannotUnlinkLastAuthMethod    = errors.New("iam: cannot unlink the last sign-in method")

	// Invitation & guard errors.
	ErrInvalidInvitation     = errors.New("iam: invalid invitation request")
	ErrInvitationUnavailable = errors.New("iam: invalid or expired invitation")
	ErrForbidden             = errors.New("iam: forbidden")
	ErrLastSystemAdmin       = errors.New("iam: cannot remove or disable the last permanent system owner")

	keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
)

// RateLimitError wraps ErrRateLimited with the retry delay so HTTP layers can emit Retry-After.
type RateLimitError struct {
	Retry time.Duration
}

func (e RateLimitError) Error() string { return ErrRateLimited.Error() }
func (e RateLimitError) Unwrap() error { return ErrRateLimited }
func (e RateLimitError) RetryAfter() time.Duration {
	if e.Retry < time.Second {
		return time.Second
	}
	return e.Retry
}

// ClientGrantResolver returns the host-declared allowed permissions for a confidential
// client_credentials grant against audience. A nil/empty result disables the grant.
type ClientGrantResolver func(ctx context.Context, client domainid.Client, audience string) ([]string, error)

// AuthConfig configures cryptographic rings, encryption keys, rate limiting, and host hooks.
type AuthConfig struct {
	ClientGrants           ClientGrantResolver
	SessionBinding         SessionBindingResolver
	RealmPriority          RealmPriorityResolver
	TokenPolicy            TokenPolicy
	SecretBox              *cryptox.SecretBox
	SigningKeyID           string
	SigningSecret          []byte
	PreviousSigningKeys    map[string][]byte
	EncryptionKeyID        string
	EncryptionKey          []byte // 32-byte raw AES-256 key
	PreviousEncryptionKeys map[string][]byte
	RequireEncryptionKey   bool
	TOTPIssuer             string
	LoginRateLimit         int           // default: 20 per window (set < 0 to disable)
	LoginRateWindow        time.Duration // default: 5 minutes
	AllowPrivateOAuthIPs   bool
	AllowLoopbackOAuth     bool // test/local-only opt-in; loopback OAuth endpoints are blocked by default
	AllowLoopbackLDAP      bool // test/local-only opt-in; loopback LDAP servers are blocked by default

	Audit       *audit.Recorder
	Ephemeral   coord.EphemeralStore
	Limiter     coord.Limiter
	OAuthClient *oauth2.Client
	Hasher      password.Hasher
	Now         func() time.Time
}

// NewTokenRing constructs an immutable fastkit/cryptox.TokenRing from cfg.
func NewTokenRing(cfg AuthConfig) (*cryptox.TokenRing, error) {
	if cfg.TokenPolicy.Ring != nil {
		return cfg.TokenPolicy.Ring, nil
	}
	keyID := strings.TrimSpace(cfg.SigningKeyID)
	if keyID == "" {
		keyID = "primary"
	}
	if len(cfg.SigningSecret) < cryptox.MinSigningKeyBytes {
		return nil, fmt.Errorf("iam: signing_secret must be at least %d bytes", cryptox.MinSigningKeyBytes)
	}
	var prev map[string][]byte
	if len(cfg.PreviousSigningKeys) > 0 {
		prev = make(map[string][]byte, len(cfg.PreviousSigningKeys))
		for id, sec := range cfg.PreviousSigningKeys {
			cp := make([]byte, len(sec))
			copy(cp, sec)
			prev[id] = cp
		}
	}
	active := make([]byte, len(cfg.SigningSecret))
	copy(active, cfg.SigningSecret)
	return cryptox.NewTokenRing(keyID, active, prev)
}

// NewSecretBox returns cfg.SecretBox if supplied, otherwise constructs a versioned
// AES-256-GCM fastkit/cryptox.SecretBox (deriving keys via HKDF-SHA256 when needed).
func NewSecretBox(cfg AuthConfig) (*cryptox.SecretBox, error) {
	if cfg.SecretBox != nil {
		return cfg.SecretBox, nil
	}
	if len(cfg.EncryptionKey) > 0 || cfg.RequireEncryptionKey || cfg.EncryptionKeyID != "" || len(cfg.PreviousEncryptionKeys) > 0 {
		if !keyIDPattern.MatchString(cfg.EncryptionKeyID) {
			return nil, errors.New("iam: explicit encryption requires a valid encryption_key_id")
		}
		if len(cfg.EncryptionKey) != 32 {
			return nil, errors.New("iam: encryption_key must be 32 bytes")
		}
		keys := make(map[string][]byte, len(cfg.PreviousEncryptionKeys)+1)
		active := make([]byte, 32)
		copy(active, cfg.EncryptionKey)
		keys[cfg.EncryptionKeyID] = active
		for id, raw := range cfg.PreviousEncryptionKeys {
			if !keyIDPattern.MatchString(id) || id == cfg.EncryptionKeyID {
				return nil, fmt.Errorf("iam: invalid or duplicate previous encryption key id %q", id)
			}
			if len(raw) != 32 {
				return nil, fmt.Errorf("iam: previous encryption key %q must be 32 bytes", id)
			}
			cp := make([]byte, 32)
			copy(cp, raw)
			keys[id] = cp
		}
		return cryptox.NewSecretBox(cfg.EncryptionKeyID, keys)
	}

	keyID := strings.TrimSpace(cfg.SigningKeyID)
	if keyID == "" {
		keyID = "primary"
	}
	if !keyIDPattern.MatchString(keyID) || len(cfg.SigningSecret) < cryptox.MinSigningKeyBytes {
		return nil, fmt.Errorf("iam: signing_secret must be at least %d bytes", cryptox.MinSigningKeyBytes)
	}
	keys := make(map[string][]byte, len(cfg.PreviousSigningKeys)+1)
	derive := func(id string, raw []byte) error {
		if !keyIDPattern.MatchString(id) || len(raw) < cryptox.MinSigningKeyBytes {
			return fmt.Errorf("iam: invalid signing key %q for secretbox derivation", id)
		}
		derived, err := hkdf.Key(sha256.New, raw, nil, "fastiam/credential-at-rest/v1", 32)
		if err != nil {
			return err
		}
		keys[id] = derived
		return nil
	}
	for id, raw := range cfg.PreviousSigningKeys {
		if err := derive(id, raw); err != nil {
			return nil, err
		}
	}
	if err := derive(keyID, cfg.SigningSecret); err != nil {
		return nil, err
	}
	return cryptox.NewSecretBox(keyID, keys)
}
