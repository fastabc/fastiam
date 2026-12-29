package iam

import (
	"errors"
	"strings"

	"github.com/fastabc/fastkit/cryptox"
)

const (
	defaultSessionPrefixBase = "iam_sess_"
	defaultPATPrefixBase     = "iam_pat_"
	defaultSvcPrefixBase     = "iam_svc_"
	defaultMachinePrefixBase = "iam_m2m_"
	defaultClientSecretBase  = "iam_csec_"
	defaultInvitePrefixBase  = "iam_inv_"
	defaultResetPrefixBase   = "iam_rst_"
	defaultOIDCConsentPrefix = "iam_consent_"
	defaultOIDCCodePrefix    = "iam_code_"
	defaultOIDCTokenPrefix   = "iam_at_"
	defaultOAuthMFAPrefix    = "iam_omfa_"
	defaultStepUpPrefixBase  = "iam_su_"
)

// TokenPolicy holds IAM-specific token prefix and realm domain conventions atop fastkit/cryptox.TokenRing.
type TokenPolicy struct {
	Ring                  *cryptox.TokenRing
	SessionTokenPrefix    string // default: "iam_sess_"
	PATTokenPrefix        string // default: "iam_pat_"
	ServiceKeyTokenPrefix string // default: "iam_svc_"
	MachineTokenPrefix    string // default: "iam_m2m_"
	ClientSecretPrefix    string // default: "iam_csec_"
	InviteTokenPrefix     string // default: "iam_inv_"
	ResetTokenPrefix      string // default: "iam_rst_"
	OIDCConsentPrefix     string // default: "iam_consent_"
	OIDCCodePrefix        string // default: "iam_code_"
	OIDCTokenPrefix       string // default: "iam_at_"
	OAuthMFAPrefix        string // default: "iam_omfa_"
	StepUpTokenPrefix     string // default: "iam_su_"
}

// Normalized returns a copy with default prefixes populated for any blank fields.
func (p TokenPolicy) Normalized() TokenPolicy {
	if p.SessionTokenPrefix == "" {
		p.SessionTokenPrefix = defaultSessionPrefixBase
	}
	if p.PATTokenPrefix == "" {
		p.PATTokenPrefix = defaultPATPrefixBase
	}
	if p.ServiceKeyTokenPrefix == "" {
		p.ServiceKeyTokenPrefix = defaultSvcPrefixBase
	}
	if p.MachineTokenPrefix == "" {
		p.MachineTokenPrefix = defaultMachinePrefixBase
	}
	if p.ClientSecretPrefix == "" {
		p.ClientSecretPrefix = defaultClientSecretBase
	}
	if p.InviteTokenPrefix == "" {
		p.InviteTokenPrefix = defaultInvitePrefixBase
	}
	if p.ResetTokenPrefix == "" {
		p.ResetTokenPrefix = defaultResetPrefixBase
	}
	if p.OIDCConsentPrefix == "" {
		p.OIDCConsentPrefix = defaultOIDCConsentPrefix
	}
	if p.OIDCCodePrefix == "" {
		p.OIDCCodePrefix = defaultOIDCCodePrefix
	}
	if p.OIDCTokenPrefix == "" {
		p.OIDCTokenPrefix = defaultOIDCTokenPrefix
	}
	if p.OAuthMFAPrefix == "" {
		p.OAuthMFAPrefix = defaultOAuthMFAPrefix
	}
	if p.StepUpTokenPrefix == "" {
		p.StepUpTokenPrefix = defaultStepUpPrefixBase
	}
	return p
}

// SessionPrefix returns the realm-scoped session prefix (`<SessionTokenPrefix><realmID>.`).
func (p TokenPolicy) SessionPrefix(realmID string) string {
	return p.Normalized().SessionTokenPrefix + strings.TrimSpace(realmID) + "."
}

// SessionDomain returns the canonical HMAC domain string for realm sessions.
func (TokenPolicy) SessionDomain(realmID string) string {
	return cryptox.Domain("realm", strings.TrimSpace(realmID), "session")
}

// IssueSession mints a realm-isolated session token and its domain-separated HMAC digest.
func (p TokenPolicy) IssueSession(realmID string) (raw, digest string, err error) {
	if p.Ring == nil {
		return "", "", errors.New("iam: nil token ring")
	}
	return p.Ring.Issue(p.SessionPrefix(realmID), p.SessionDomain(realmID))
}

// HashSession hashes a raw session token strictly under realmID's prefix and HMAC domain.
func (p TokenPolicy) HashSession(realmID, raw string) (string, error) {
	if p.Ring == nil {
		return "", errors.New("iam: nil token ring")
	}
	return p.Ring.Hash(p.SessionPrefix(realmID), p.SessionDomain(realmID), raw)
}

// PATPrefix returns the realm-scoped PAT prefix (`<PATTokenPrefix><realmID>.`).
func (p TokenPolicy) PATPrefix(realmID string) string {
	return p.Normalized().PATTokenPrefix + strings.TrimSpace(realmID) + "."
}

// PATDomain returns the canonical HMAC domain for realm personal access tokens.
func (TokenPolicy) PATDomain(realmID string) string {
	return cryptox.Domain("realm", strings.TrimSpace(realmID), "pat")
}

// IssuePAT mints a realm-scoped personal access token and its digest.
func (p TokenPolicy) IssuePAT(realmID string) (raw, digest string, err error) {
	if p.Ring == nil {
		return "", "", errors.New("iam: nil token ring")
	}
	return p.Ring.Issue(p.PATPrefix(realmID), p.PATDomain(realmID))
}

// HashPAT hashes a raw PAT under realmID's prefix and HMAC domain.
func (p TokenPolicy) HashPAT(realmID, raw string) (string, error) {
	if p.Ring == nil {
		return "", errors.New("iam: nil token ring")
	}
	return p.Ring.Hash(p.PATPrefix(realmID), p.PATDomain(realmID), raw)
}

// ServiceKeyPrefix returns the realm-scoped service key prefix.
func (p TokenPolicy) ServiceKeyPrefix(realmID string) string {
	return p.Normalized().ServiceKeyTokenPrefix + strings.TrimSpace(realmID) + "."
}

// ServiceKeyDomain returns the canonical HMAC domain for realm service keys.
func (TokenPolicy) ServiceKeyDomain(realmID string) string {
	return cryptox.Domain("realm", strings.TrimSpace(realmID), "service_key")
}

// ResetPrefix returns the realm-scoped password reset prefix.
func (p TokenPolicy) ResetPrefix(realmID string) string {
	return p.Normalized().ResetTokenPrefix + strings.TrimSpace(realmID) + "."
}

// ResetDomain returns the canonical HMAC domain for password resets.
func (TokenPolicy) ResetDomain(realmID string) string {
	return cryptox.Domain("realm", strings.TrimSpace(realmID), "password_reset")
}

// InvitePrefix returns the realm-scoped invitation token prefix.
func (p TokenPolicy) InvitePrefix(realmID string) string {
	return p.Normalized().InviteTokenPrefix + strings.TrimSpace(realmID) + "."
}

// InviteDomain returns the canonical HMAC domain for realm invitations.
func (TokenPolicy) InviteDomain(realmID string) string {
	return cryptox.Domain("realm", strings.TrimSpace(realmID), "invitation")
}

// MachinePrefix returns the realm-scoped client_credentials access token prefix.
func (p TokenPolicy) MachinePrefix(realmID string) string {
	return p.Normalized().MachineTokenPrefix + strings.TrimSpace(realmID) + "."
}

// MachineDomain returns the canonical HMAC domain for client_credentials tokens.
func (TokenPolicy) MachineDomain(realmID string) string {
	return cryptox.Domain("oidc", "client_credentials", strings.TrimSpace(realmID))
}

// OIDCConsentPrefixFor returns the realm-scoped OIDC consent challenge prefix.
func (p TokenPolicy) OIDCConsentPrefixFor(realmID string) string {
	return p.Normalized().OIDCConsentPrefix + strings.TrimSpace(realmID) + "."
}

// OIDCCodePrefixFor returns the realm-scoped OIDC authorization code prefix.
func (p TokenPolicy) OIDCCodePrefixFor(realmID string) string {
	return p.Normalized().OIDCCodePrefix + strings.TrimSpace(realmID) + "."
}

// OIDCTokenPrefixFor returns the realm-scoped OIDC access token prefix.
func (p TokenPolicy) OIDCTokenPrefixFor(realmID string) string {
	return p.Normalized().OIDCTokenPrefix + strings.TrimSpace(realmID) + "."
}

// StepUpPrefix returns the realm-scoped single-use step-up proof prefix.
func (p TokenPolicy) StepUpPrefix(realmID string) string {
	return p.Normalized().StepUpTokenPrefix + strings.TrimSpace(realmID) + "."
}

// StepUpDomain returns the canonical HMAC domain for a session-bound step-up proof.
func (TokenPolicy) StepUpDomain(realmID, sessionID string) string {
	return cryptox.Domain(stepUpNamespace, strings.TrimSpace(realmID), strings.TrimSpace(sessionID))
}
