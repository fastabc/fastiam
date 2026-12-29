package identity

import (
	"time"
)

// SessionGeo carries optional coarse geolocation and ASN metadata resolved from a session IP.
type SessionGeo struct {
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Region      string `json:"region,omitempty"`
	City        string `json:"city,omitempty"`
	ASN         uint32 `json:"asn,omitempty"`
	ASNOrg      string `json:"asn_org,omitempty"`
}

// Session represents an authenticated session strictly isolated to a single Realm.
type Session struct {
	ID         string     `json:"id"`
	RealmID    string     `json:"realm_id"`
	AccountID  string     `json:"account_id"`
	ClientID   string     `json:"client_id,omitempty"`
	BindingKey string     `json:"binding_key,omitempty"`
	TokenHash  string     `json:"-"`
	IP         string     `json:"ip,omitempty"`
	UserAgent  string     `json:"user_agent,omitempty"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Clone returns a deep copy of Session.
func (s Session) Clone() Session {
	s.LastSeenAt = cloneTimePtr(s.LastSeenAt)
	s.RevokedAt = cloneTimePtr(s.RevokedAt)
	return s
}
