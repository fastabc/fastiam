package oauth2

import (
	"slices"
	"strings"
)

const (
	TokenAuthPost  = "client_secret_post"
	TokenAuthBasic = "client_secret_basic"
	TokenAuthQuery = "query"
)

const (
	PresetGoogle        = "google"
	PresetGitHub        = "github"
	PresetMicrosoft     = "microsoft"
	PresetApple         = "apple"
	PresetFacebook      = "facebook"
	PresetWeChat        = "wechat"
	PresetX             = "x"
	PresetLinkedIn      = "linkedin"
	PresetDiscord       = "discord"
	PresetGitLab        = "gitlab"
	PresetSlack         = "slack"
	PresetAmazon        = "amazon"
	PresetAWSCognito    = "aws_cognito"
	PresetAzureADB2C    = "azure_ad_b2c"
	PresetQQ            = "qq"
	PresetLine          = "line"
	PresetKakao         = "kakao"
	PresetNaver         = "naver"
	PresetPayPal        = "paypal"
	PresetYahoo         = "yahoo"
	PresetSpotify       = "spotify"
	PresetTwitch        = "twitch"
	PresetBitbucket     = "bitbucket"
	PresetZoom          = "zoom"
	PresetDropbox       = "dropbox"
	PresetInstagram     = "instagram"
	PresetPinterest     = "pinterest"
	PresetShopify       = "shopify"
	PresetEbay          = "ebay"
	PresetVK            = "vk"
	PresetYandex        = "yandex"
	PresetBattlenet     = "battlenet"
	PresetStackOverflow = "stackoverflow"
	PresetAsana         = "asana"
	PresetPatreon       = "patreon"
	PresetUber          = "uber"
	PresetCoinbase      = "coinbase"
	PresetStrava        = "strava"
	PresetFitbit        = "fitbit"
	PresetMailchimp     = "mailchimp"
	PresetHeroku        = "heroku"
	PresetPipedrive     = "pipedrive"
	PresetMailru        = "mailru"
	PresetOdnoklassniki = "odnoklassniki"
	PresetRakuten       = "rakuten"
	PresetFoursquare    = "foursquare"
	PresetOpenStreetMap = "openstreetmap"
	PresetAsgardeo      = "asgardeo"
	PresetWithings      = "withings"
	PresetSplitwise     = "splitwise"
	PresetCERN          = "cern"
	PresetBadgr         = "badgr"

	PresetOIDC   = "oidc"
	PresetCustom = "custom"
)

type presetSpec struct {
	kind            string
	displayName     string
	order           int
	issuer          string
	authURL         string
	tokenURL        string
	userInfoURL     string
	jwksURL         string
	scopes          []string
	pkce            bool
	tokenAuthMethod string
	scopeSeparator  string
	defaultTenant   string
	usesIDToken     bool
	tokenUserOnly   bool
}

var builtinPresetSpecs = []presetSpec{
	{kind: PresetGoogle, displayName: "Google", order: 10, issuer: "https://accounts.google.com", authURL: "https://accounts.google.com/o/oauth2/v2/auth", tokenURL: "https://oauth2.googleapis.com/token", userInfoURL: "https://openidconnect.googleapis.com/v1/userinfo", scopes: []string{"openid", "email", "profile"}, pkce: true},
	{kind: PresetGitHub, displayName: "GitHub", order: 20, issuer: "https://github.com", authURL: "https://github.com/login/oauth/authorize", tokenURL: "https://github.com/login/oauth/access_token", userInfoURL: "https://api.github.com/user", scopes: []string{"read:user", "user:email"}, pkce: true},
	{kind: PresetMicrosoft, displayName: "Microsoft (Entra ID)", order: 30, issuer: "https://login.microsoftonline.com/common/v2.0", authURL: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", tokenURL: "https://login.microsoftonline.com/common/oauth2/v2.0/token", userInfoURL: "https://graph.microsoft.com/v1.0/me", scopes: []string{"openid", "profile", "email", "User.Read"}, pkce: true, defaultTenant: "common"},
	{kind: PresetApple, displayName: "Apple", order: 40, issuer: "https://appleid.apple.com", authURL: "https://appleid.apple.com/auth/authorize", tokenURL: "https://appleid.apple.com/auth/token", jwksURL: defaultAppleJWKSURL, scopes: []string{"name", "email"}, usesIDToken: true},
	{kind: PresetFacebook, displayName: "Facebook", order: 50, issuer: "https://www.facebook.com", authURL: "https://www.facebook.com/v22.0/dialog/oauth", tokenURL: "https://graph.facebook.com/v22.0/oauth/access_token", userInfoURL: "https://graph.facebook.com/v22.0/me?fields=id,name,email,picture", scopes: []string{"email", "public_profile"}, scopeSeparator: ","},
	{kind: PresetWeChat, displayName: "WeChat (微信)", order: 60, issuer: "https://open.weixin.qq.com", authURL: "https://open.weixin.qq.com/connect/qrconnect", tokenURL: "https://api.weixin.qq.com/sns/oauth2/access_token", userInfoURL: "https://api.weixin.qq.com/sns/userinfo", scopes: []string{"snsapi_login"}, tokenAuthMethod: TokenAuthQuery, scopeSeparator: ","},
	{kind: PresetX, displayName: "X (Twitter)", order: 70, issuer: "https://x.com", authURL: "https://x.com/i/oauth2/authorize", tokenURL: "https://api.x.com/2/oauth2/token", userInfoURL: "https://api.x.com/2/users/me?user.fields=profile_image_url,username,name", scopes: []string{"users.read", "tweet.read"}, pkce: true, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetLinkedIn, displayName: "LinkedIn", order: 80, issuer: "https://www.linkedin.com/oauth", authURL: "https://www.linkedin.com/oauth/v2/authorization", tokenURL: "https://www.linkedin.com/oauth/v2/accessToken", userInfoURL: "https://api.linkedin.com/v2/userinfo", scopes: []string{"openid", "profile", "email"}},
	{kind: PresetDiscord, displayName: "Discord", order: 90, issuer: "https://discord.com", authURL: "https://discord.com/oauth2/authorize", tokenURL: "https://discord.com/api/oauth2/token", userInfoURL: "https://discord.com/api/users/@me", scopes: []string{"identify", "email"}, pkce: true},
	{kind: PresetGitLab, displayName: "GitLab", order: 100, issuer: "https://gitlab.com", authURL: "https://gitlab.com/oauth/authorize", tokenURL: "https://gitlab.com/oauth/token", userInfoURL: "https://gitlab.com/oauth/userinfo", scopes: []string{"openid", "profile", "email"}, pkce: true},
	{kind: PresetSlack, displayName: "Slack", order: 110, issuer: "https://slack.com", authURL: "https://slack.com/openid/connect/authorize", tokenURL: "https://slack.com/api/openid.connect.token", userInfoURL: "https://slack.com/api/openid.connect.userInfo", scopes: []string{"openid", "profile", "email"}, pkce: true},
	{kind: PresetAmazon, displayName: "Amazon", order: 120, issuer: "https://www.amazon.com", authURL: "https://www.amazon.com/ap/oa", tokenURL: "https://api.amazon.com/auth/o2/token", userInfoURL: "https://api.amazon.com/user/profile", scopes: []string{"profile"}, pkce: true},
	{kind: PresetAWSCognito, displayName: "AWS Cognito", order: 130, scopes: []string{"openid", "email", "profile"}, pkce: true},
	{kind: PresetAzureADB2C, displayName: "Azure AD B2C", order: 140, scopes: []string{"openid", "profile", "email"}, pkce: true, usesIDToken: true},
	{kind: PresetQQ, displayName: "QQ", order: 150, issuer: "https://graph.qq.com", authURL: "https://graph.qq.com/oauth2.0/authorize", tokenURL: "https://graph.qq.com/oauth2.0/token", userInfoURL: "https://graph.qq.com/user/get_user_info", scopes: []string{"get_user_info"}, tokenAuthMethod: TokenAuthQuery},
	{kind: PresetLine, displayName: "LINE", order: 160, issuer: "https://access.line.me", authURL: "https://access.line.me/oauth2/v2.1/authorize", tokenURL: "https://api.line.me/oauth2/v2.1/token", userInfoURL: "https://api.line.me/v2/profile", scopes: []string{"profile", "openid", "email"}, pkce: true},
	{kind: PresetKakao, displayName: "Kakao", order: 170, issuer: "https://kauth.kakao.com", authURL: "https://kauth.kakao.com/oauth/authorize", tokenURL: "https://kauth.kakao.com/oauth/token", userInfoURL: "https://kapi.kakao.com/v2/user/me", scopes: []string{"profile_nickname", "profile_image", "account_email"}, pkce: true},
	{kind: PresetNaver, displayName: "Naver", order: 180, issuer: "https://nid.naver.com", authURL: "https://nid.naver.com/oauth2.0/authorize", tokenURL: "https://nid.naver.com/oauth2.0/token", userInfoURL: "https://openapi.naver.com/v1/nid/me"},
	{kind: PresetPayPal, displayName: "PayPal", order: 190, issuer: "https://www.paypal.com", authURL: "https://www.paypal.com/webapps/auth/protocol/openidconnect/v1/authorize", tokenURL: "https://api.paypal.com/v1/identity/openidconnect/tokenservice", userInfoURL: "https://api.paypal.com/v1/identity/openidconnect/userinfo?schema=paypalv1.1", scopes: []string{"openid", "profile", "email"}, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetYahoo, displayName: "Yahoo", order: 200, issuer: "https://api.login.yahoo.com", authURL: "https://api.login.yahoo.com/oauth2/request_auth", tokenURL: "https://api.login.yahoo.com/oauth2/get_token", userInfoURL: "https://api.login.yahoo.com/openid/v1/userinfo", scopes: []string{"openid", "profile", "email"}, pkce: true, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetSpotify, displayName: "Spotify", order: 210, issuer: "https://accounts.spotify.com", authURL: "https://accounts.spotify.com/authorize", tokenURL: "https://accounts.spotify.com/api/token", userInfoURL: "https://api.spotify.com/v1/me", scopes: []string{"user-read-email", "user-read-private"}, pkce: true, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetTwitch, displayName: "Twitch", order: 220, issuer: "https://id.twitch.tv/oauth2", authURL: "https://id.twitch.tv/oauth2/authorize", tokenURL: "https://id.twitch.tv/oauth2/token", userInfoURL: "https://id.twitch.tv/oauth2/userinfo", scopes: []string{"openid", "user:read:email"}, pkce: true},
	{kind: PresetBitbucket, displayName: "Bitbucket", order: 230, issuer: "https://bitbucket.org", authURL: "https://bitbucket.org/site/oauth2/authorize", tokenURL: "https://bitbucket.org/site/oauth2/access_token", userInfoURL: "https://api.bitbucket.org/2.0/user", scopes: []string{"account", "email"}, pkce: true, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetZoom, displayName: "Zoom", order: 240, issuer: "https://zoom.us", authURL: "https://zoom.us/oauth/authorize", tokenURL: "https://zoom.us/oauth/token", userInfoURL: "https://api.zoom.us/v2/users/me", scopes: []string{"user:read:user"}, pkce: true, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetDropbox, displayName: "Dropbox", order: 250, issuer: "https://www.dropbox.com", authURL: "https://www.dropbox.com/oauth2/authorize", tokenURL: "https://api.dropboxapi.com/oauth2/token", userInfoURL: "https://api.dropboxapi.com/2/users/get_current_account", scopes: []string{"account_info.read"}, pkce: true},
	{kind: PresetInstagram, displayName: "Instagram", order: 260, issuer: "https://api.instagram.com", authURL: "https://api.instagram.com/oauth/authorize", tokenURL: "https://api.instagram.com/oauth/access_token", userInfoURL: "https://graph.instagram.com/v21.0/me?fields=user_id,id,username,name,profile_picture_url", scopes: []string{"instagram_business_basic"}, scopeSeparator: ","},
	{kind: PresetPinterest, displayName: "Pinterest", order: 270, issuer: "https://www.pinterest.com", authURL: "https://www.pinterest.com/oauth/", tokenURL: "https://api.pinterest.com/v5/oauth/token", userInfoURL: "https://api.pinterest.com/v5/user_account", scopes: []string{"user_accounts:read"}, tokenAuthMethod: TokenAuthBasic, scopeSeparator: ","},
	{kind: PresetShopify, displayName: "Shopify", order: 280, scopes: []string{"read_orders"}, scopeSeparator: ","},
	{kind: PresetEbay, displayName: "eBay", order: 290, issuer: "https://auth.ebay.com", authURL: "https://auth.ebay.com/oauth2/authorize", tokenURL: "https://api.ebay.com/identity/v1/oauth2/token", userInfoURL: "https://apiz.ebay.com/commerce/identity/v1/user/", scopes: []string{"https://api.ebay.com/oauth/api_scope/commerce.identity.readonly"}, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetVK, displayName: "VK (VKontakte)", order: 300, issuer: "https://oauth.vk.com", authURL: "https://oauth.vk.com/authorize", tokenURL: "https://oauth.vk.com/access_token", userInfoURL: "https://api.vk.com/method/users.get?v=5.199&fields=photo_200,screen_name", scopes: []string{"email"}, scopeSeparator: ","},
	{kind: PresetYandex, displayName: "Yandex", order: 310, issuer: "https://oauth.yandex.com", authURL: "https://oauth.yandex.com/authorize", tokenURL: "https://oauth.yandex.com/token", userInfoURL: "https://login.yandex.ru/info?format=json", scopes: []string{"login:email", "login:info", "login:avatar"}, pkce: true},
	{kind: PresetBattlenet, displayName: "Battle.net", order: 320, issuer: "https://oauth.battle.net", authURL: "https://battle.net/oauth/authorize", tokenURL: "https://battle.net/oauth/token", userInfoURL: "https://oauth.battle.net/oauth/userinfo", scopes: []string{"openid"}, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetStackOverflow, displayName: "Stack Overflow", order: 330, issuer: "https://stackoverflow.com", authURL: "https://stackoverflow.com/oauth", tokenURL: "https://stackoverflow.com/oauth/access_token", userInfoURL: "https://api.stackexchange.com/2.3/me?site=stackoverflow"},
	{kind: PresetAsana, displayName: "Asana", order: 340, issuer: "https://app.asana.com", authURL: "https://app.asana.com/-/oauth_authorize", tokenURL: "https://app.asana.com/-/oauth_token", userInfoURL: "https://app.asana.com/api/1.0/users/me", scopes: []string{"openid", "profile", "email"}, pkce: true},
	{kind: PresetPatreon, displayName: "Patreon", order: 350, issuer: "https://www.patreon.com", authURL: "https://www.patreon.com/oauth2/authorize", tokenURL: "https://www.patreon.com/api/oauth2/token", userInfoURL: "https://www.patreon.com/api/oauth2/v2/identity?fields%5Buser%5D=email,full_name,image_url,is_email_verified", scopes: []string{"identity", "identity[email]"}},
	{kind: PresetUber, displayName: "Uber", order: 360, issuer: "https://login.uber.com", authURL: "https://login.uber.com/oauth/v2/authorize", tokenURL: "https://login.uber.com/oauth/v2/token", userInfoURL: "https://api.uber.com/v1.2/me", scopes: []string{"profile"}},
	{kind: PresetCoinbase, displayName: "Coinbase", order: 370, issuer: "https://login.coinbase.com", authURL: "https://login.coinbase.com/oauth2/auth", tokenURL: "https://login.coinbase.com/oauth2/token", userInfoURL: "https://api.coinbase.com/v2/user", scopes: []string{"wallet:user:read", "wallet:user:email"}, pkce: true},
	{kind: PresetStrava, displayName: "Strava", order: 380, issuer: "https://www.strava.com", authURL: "https://www.strava.com/oauth/authorize", tokenURL: "https://www.strava.com/oauth/token", userInfoURL: "https://www.strava.com/api/v3/athlete", scopes: []string{"read"}, scopeSeparator: ","},
	{kind: PresetFitbit, displayName: "Fitbit", order: 390, issuer: "https://www.fitbit.com", authURL: "https://www.fitbit.com/oauth2/authorize", tokenURL: "https://api.fitbit.com/oauth2/token", userInfoURL: "https://api.fitbit.com/1/user/-/profile.json", scopes: []string{"profile"}, pkce: true, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetMailchimp, displayName: "Mailchimp", order: 400, issuer: "https://login.mailchimp.com", authURL: "https://login.mailchimp.com/oauth2/authorize", tokenURL: "https://login.mailchimp.com/oauth2/token", userInfoURL: "https://login.mailchimp.com/oauth2/metadata"},
	{kind: PresetHeroku, displayName: "Heroku", order: 410, issuer: "https://id.heroku.com", authURL: "https://id.heroku.com/oauth/authorize", tokenURL: "https://id.heroku.com/oauth/token", userInfoURL: "https://api.heroku.com/account", scopes: []string{"identity"}},
	{kind: PresetPipedrive, displayName: "Pipedrive", order: 420, issuer: "https://oauth.pipedrive.com", authURL: "https://oauth.pipedrive.com/oauth/authorize", tokenURL: "https://oauth.pipedrive.com/oauth/token", userInfoURL: "https://api.pipedrive.com/v1/users/me", scopes: []string{"users:read"}, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetMailru, displayName: "Mail.ru", order: 430, issuer: "https://o2.mail.ru", authURL: "https://o2.mail.ru/login", tokenURL: "https://o2.mail.ru/token", userInfoURL: "https://oauth.mail.ru/userinfo", scopes: []string{"userinfo"}, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetOdnoklassniki, displayName: "Odnoklassniki (OK.ru)", order: 440, issuer: "https://www.odnoklassniki.ru", authURL: "https://www.odnoklassniki.ru/oauth/authorize", tokenURL: "https://api.odnoklassniki.ru/oauth/token.do", userInfoURL: "https://api.ok.ru/fb.do", scopes: []string{"VALUABLE_ACCESS", "GET_EMAIL"}},
	{kind: PresetRakuten, displayName: "Rakuten", order: 450, issuer: "https://app.rakuten.co.jp", authURL: "https://app.rakuten.co.jp/services/authorize", tokenURL: "https://app.rakuten.co.jp/services/token", userInfoURL: "https://login.account.rakuten.com/oauth2/v1/userinfo", scopes: []string{"openid", "profile", "email"}, tokenAuthMethod: TokenAuthBasic},
	{kind: PresetFoursquare, displayName: "Foursquare", order: 460, issuer: "https://foursquare.com", authURL: "https://foursquare.com/oauth2/authorize", tokenURL: "https://foursquare.com/oauth2/access_token", userInfoURL: "https://api.foursquare.com/v2/users/self?v=20260101"},
	{kind: PresetOpenStreetMap, displayName: "OpenStreetMap", order: 470, issuer: "https://www.openstreetmap.org", authURL: "https://www.openstreetmap.org/oauth2/authorize", tokenURL: "https://www.openstreetmap.org/oauth2/token", userInfoURL: "https://api.openstreetmap.org/api/0.6/user/details.json", scopes: []string{"read_prefs"}, pkce: true},
	{kind: PresetAsgardeo, displayName: "Asgardeo (WSO2)", order: 480, scopes: []string{"openid", "profile", "email"}, pkce: true},
	{kind: PresetWithings, displayName: "Withings", order: 490, issuer: "https://account.withings.com", authURL: "https://account.withings.com/oauth2_user/authorize2", tokenURL: "https://wbsapi.withings.net/v2/oauth2", scopes: []string{"user.info"}, scopeSeparator: ",", tokenUserOnly: true},
	{kind: PresetSplitwise, displayName: "Splitwise", order: 500, issuer: "https://www.splitwise.com", authURL: "https://www.splitwise.com/oauth/authorize", tokenURL: "https://www.splitwise.com/oauth/token", userInfoURL: "https://secure.splitwise.com/api/v3.0/get_current_user"},
	{kind: PresetCERN, displayName: "CERN", order: 510, issuer: "https://auth.cern.ch/auth/realms/cern", authURL: "https://auth.cern.ch/auth/realms/cern/protocol/openid-connect/auth", tokenURL: "https://auth.cern.ch/auth/realms/cern/protocol/openid-connect/token", userInfoURL: "https://auth.cern.ch/auth/realms/cern/protocol/openid-connect/userinfo", scopes: []string{"openid", "profile", "email"}, pkce: true},
	{kind: PresetBadgr, displayName: "Badgr (Canvas Badges)", order: 520, issuer: "https://badgr.com", authURL: "https://badgr.com/auth/oauth2/authorize", tokenURL: "https://api.badgr.io/o/token", userInfoURL: "https://api.badgr.io/v2/users/self", scopes: []string{"r:profile"}},
}

var genericPresetOrder = map[string]int{
	PresetOIDC:   900,
	PresetCustom: 910,
}

var (
	builtinPresetList      []string
	builtinPresetSpecByKey map[string]presetSpec
)

func init() {
	builtinPresetList = make([]string, 0, len(builtinPresetSpecs))
	builtinPresetSpecByKey = make(map[string]presetSpec, len(builtinPresetSpecs))
	for _, s := range builtinPresetSpecs {
		if s.tokenAuthMethod == "" {
			s.tokenAuthMethod = TokenAuthPost
		}
		if s.scopeSeparator == "" {
			s.scopeSeparator = " "
		}
		builtinPresetList = append(builtinPresetList, s.kind)
		builtinPresetSpecByKey[s.kind] = s
	}
}

// BuiltinPresets returns the canonical list of built-in OAuth2/OIDC provider preset names
// ordered by global real-world usage and adoption.
func BuiltinPresets() []string {
	return slices.Clone(builtinPresetList)
}

// IsBuiltinPreset reports whether kind is one of the built-in OAuth2/OIDC presets.
func IsBuiltinPreset(kind string) bool {
	_, ok := builtinPresetSpecByKey[strings.ToLower(strings.TrimSpace(kind))]
	return ok
}

// CanonicalOrder returns the popularity-ranked display ordering key for a preset or generic
// provider kind (900 for oidc, 910 for custom, 999 for unknown kinds).
func CanonicalOrder(kind string) int {
	k := strings.ToLower(strings.TrimSpace(kind))
	if spec, ok := builtinPresetSpecByKey[k]; ok {
		return spec.order
	}
	if ord, ok := genericPresetOrder[k]; ok {
		return ord
	}
	return 999
}
