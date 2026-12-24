package identity

// LoginInput carries credentials and request context for interactive login.
type LoginInput struct {
	RealmID    string
	Identifier string
	Password   string `json:"-"`
	TOTPCode   string `json:"-"`
	IP         string
	UserAgent  string
	HTTPS      bool
}

// AuthResult is the transport-independent outcome of interactive login.
// Token is intentionally excluded from default JSON serialization so accidental
// logging or audit marshaling never leaks plaintext session credentials; HTTP
// handlers emit it explicitly via a dedicated response DTO.
type AuthResult struct {
	Token   string  `json:"-"`
	Session Session `json:"session"`
	Account Account `json:"account"`
}
