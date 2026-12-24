package identity

import (
	"maps"
	"slices"
	"time"
)

// IdPKind classifies an upstream authentication provider configured for a Realm.
type IdPKind string

const (
	IdPKindOIDC          IdPKind = "oidc"
	IdPKindCustom        IdPKind = "custom"
	IdPKindLDAP          IdPKind = "ldap"
	IdPKindGoogle        IdPKind = "google"
	IdPKindGitHub        IdPKind = "github"
	IdPKindMicrosoft     IdPKind = "microsoft"
	IdPKindApple         IdPKind = "apple"
	IdPKindFacebook      IdPKind = "facebook"
	IdPKindWeChat        IdPKind = "wechat"
	IdPKindX             IdPKind = "x"
	IdPKindLinkedIn      IdPKind = "linkedin"
	IdPKindDiscord       IdPKind = "discord"
	IdPKindGitLab        IdPKind = "gitlab"
	IdPKindSlack         IdPKind = "slack"
	IdPKindAmazon        IdPKind = "amazon"
	IdPKindAWSCognito    IdPKind = "aws_cognito"
	IdPKindAzureADB2C    IdPKind = "azure_ad_b2c"
	IdPKindQQ            IdPKind = "qq"
	IdPKindLine          IdPKind = "line"
	IdPKindKakao         IdPKind = "kakao"
	IdPKindNaver         IdPKind = "naver"
	IdPKindPayPal        IdPKind = "paypal"
	IdPKindYahoo         IdPKind = "yahoo"
	IdPKindSpotify       IdPKind = "spotify"
	IdPKindTwitch        IdPKind = "twitch"
	IdPKindBitbucket     IdPKind = "bitbucket"
	IdPKindZoom          IdPKind = "zoom"
	IdPKindDropbox       IdPKind = "dropbox"
	IdPKindInstagram     IdPKind = "instagram"
	IdPKindPinterest     IdPKind = "pinterest"
	IdPKindShopify       IdPKind = "shopify"
	IdPKindEbay          IdPKind = "ebay"
	IdPKindVK            IdPKind = "vk"
	IdPKindYandex        IdPKind = "yandex"
	IdPKindBattlenet     IdPKind = "battlenet"
	IdPKindStackOverflow IdPKind = "stackoverflow"
	IdPKindAsana         IdPKind = "asana"
	IdPKindPatreon       IdPKind = "patreon"
	IdPKindUber          IdPKind = "uber"
	IdPKindCoinbase      IdPKind = "coinbase"
	IdPKindStrava        IdPKind = "strava"
	IdPKindFitbit        IdPKind = "fitbit"
	IdPKindMailchimp     IdPKind = "mailchimp"
	IdPKindHeroku        IdPKind = "heroku"
	IdPKindPipedrive     IdPKind = "pipedrive"
	IdPKindMailru        IdPKind = "mailru"
	IdPKindOdnoklassniki IdPKind = "odnoklassniki"
	IdPKindRakuten       IdPKind = "rakuten"
	IdPKindFoursquare    IdPKind = "foursquare"
	IdPKindOpenStreetMap IdPKind = "openstreetmap"
	IdPKindAsgardeo      IdPKind = "asgardeo"
	IdPKindWithings      IdPKind = "withings"
	IdPKindSplitwise     IdPKind = "splitwise"
	IdPKindCERN          IdPKind = "cern"
	IdPKindBadgr         IdPKind = "badgr"
)

// IdentityProvider configures an OAuth2/OIDC or LDAPv3 identity source scoped to a Realm.
type IdentityProvider struct {
	RealmID        string            `json:"realm_id"`
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Kind           IdPKind           `json:"kind"`
	Enabled        bool              `json:"enabled"`
	AutoRegister   bool              `json:"auto_register"`
	DefaultRoleIDs []string          `json:"default_role_ids,omitempty"`
	ConfigCipher   string            `json:"-"`
	PublicConfig   map[string]string `json:"public_config,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// Clone returns a deep copy of IdentityProvider.
func (p IdentityProvider) Clone() IdentityProvider {
	p.DefaultRoleIDs = slices.Clone(p.DefaultRoleIDs)
	p.PublicConfig = maps.Clone(p.PublicConfig)
	return p
}

// ExternalIdentity binds an external (provider_id, issuer, subject) tuple to an Account inside a Realm.
type ExternalIdentity struct {
	RealmID       string    `json:"realm_id"`
	ProviderID    string    `json:"provider_id"`
	Issuer        string    `json:"issuer"`
	Subject       string    `json:"subject"`
	AccountID     string    `json:"account_id"`
	Email         string    `json:"email,omitempty"`
	EmailVerified bool      `json:"email_verified,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}
