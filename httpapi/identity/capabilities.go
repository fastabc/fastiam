package identity

// AuthCapabilities reports the exact self-service endpoints mounted on Handler.
// Hosts map this snapshot into shell.AuthModeConfig so UI visibility never drifts
// from mounted routes. It never grants execution authority.
type AuthCapabilities struct {
	CookieOnly            bool `json:"cookie_only"`
	ProfileWriteEnabled   bool `json:"profile_write_enabled"`
	PasswordChangeEnabled bool `json:"password_change_enabled"`
	RegistrationEnabled   bool `json:"registration_enabled"`
	InvitationEnabled     bool `json:"invitation_registration_enabled"`
	PersonalTokensEnabled bool `json:"personal_tokens_enabled"`
	OAuthLinkingEnabled   bool `json:"oauth_linking_enabled"`
	PasswordEnabled       bool `json:"password_enabled"`
	MFAEnabled            bool `json:"mfa_enabled"`
}

// Capabilities returns an immutable snapshot of the self-service routes mounted
// on this Handler.
func (h *Handler) Capabilities() AuthCapabilities {
	return h.caps
}
