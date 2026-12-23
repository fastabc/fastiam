package identity

// IssuedToken contains a newly generated Personal Access Token and public
// credential metadata. The plaintext is returned explicitly, never as JSON.
type IssuedToken struct {
	Credential Credential `json:"credential"`
	Token      string     `json:"-"`
}

// IssuedInvitation contains the one-time invitation proof and its public record.
type IssuedInvitation struct {
	Invitation Invitation `json:"invitation"`
	Proof      string     `json:"-"`
}

// RegisteredClient returns public client metadata and a single delivery of
// the plaintext secret. Public clients cannot have a secret.
type RegisteredClient struct {
	Client Client `json:"client"`
	Secret string `json:"-"`
}
