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

// ConfigFieldDescriptor describes one configuration parameter/key for an OAuth2/OIDC provider preset.
type ConfigFieldDescriptor struct {
	Key           string `json:"key"`
	EnvKey        string `json:"env_key,omitempty"`
	Label         string `json:"label"`
	LabelZH       string `json:"label_zh,omitempty"`
	Type          string `json:"type"` // string | secret | url | boolean | string_list
	Required      bool   `json:"required"`
	Secret        bool   `json:"secret,omitempty"`
	Advanced      bool   `json:"advanced,omitempty"`
	DefaultValue  string `json:"default_value,omitempty"`
	Placeholder   string `json:"placeholder,omitempty"`
	Description   string `json:"description,omitempty"`
	DescriptionZH string `json:"description_zh,omitempty"`
}

// PresetDescriptor describes a built-in OAuth2/OIDC provider preset, its popularity ordering,
// endpoint defaults, required/optional config keys, and setup instructions.
type PresetDescriptor struct {
	Kind               string                  `json:"kind"`
	DisplayName        string                  `json:"display_name"`
	Category           string                  `json:"category"` // global | developer | enterprise | social | commerce | regional | lifestyle | generic
	Order              int                     `json:"order"`
	GolangOAuth2Ref    string                  `json:"golang_oauth2_ref,omitempty"`
	Protocol           string                  `json:"protocol"` // oidc | oauth2
	DefaultIssuer      string                  `json:"default_issuer,omitempty"`
	DefaultAuthURL     string                  `json:"default_auth_url,omitempty"`
	DefaultTokenURL    string                  `json:"default_token_url,omitempty"`
	DefaultUserInfoURL string                  `json:"default_user_info_url,omitempty"`
	DefaultJWKSURL     string                  `json:"default_jwks_url,omitempty"`
	DefaultScopes      []string                `json:"default_scopes,omitempty"`
	DefaultPKCE        bool                    `json:"default_pkce"`
	TokenAuthMethod    string                  `json:"token_auth_method"` // client_secret_post | client_secret_basic | query
	ConsoleURL         string                  `json:"console_url,omitempty"`
	DocsURL            string                  `json:"docs_url,omitempty"`
	Summary            string                  `json:"summary"`
	SummaryZH          string                  `json:"summary_zh,omitempty"`
	SetupSteps         []string                `json:"setup_steps,omitempty"`
	SetupStepsZH       []string                `json:"setup_steps_zh,omitempty"`
	Notes              string                  `json:"notes,omitempty"`
	NotesZH            string                  `json:"notes_zh,omitempty"`
	CallbackPathHint   string                  `json:"callback_path_hint,omitempty"`
	Fields             []ConfigFieldDescriptor `json:"fields"`
}

// Clone returns a deep copy of PresetDescriptor.
func (d PresetDescriptor) Clone() PresetDescriptor {
	d.DefaultScopes = slices.Clone(d.DefaultScopes)
	d.SetupSteps = slices.Clone(d.SetupSteps)
	d.SetupStepsZH = slices.Clone(d.SetupStepsZH)
	d.Fields = slices.Clone(d.Fields)
	return d
}

type presetSpec struct {
	desc           PresetDescriptor
	scopeSeparator string
	requiresTenant bool
	defaultTenant  string
	requiresDomain bool
	optionalDomain string
	requiresPolicy bool
	requiresHost   bool
	usesIDToken    bool // Apple / Azure AD B2C: authenticates via signed id_token + JWKS when user_info_url is unset
	tokenUserOnly  bool // Withings: user id can come directly from token response without mandatory user_info_url
}

func envVarKey(kind, field string) string {
	k := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(kind), "-", "_"))
	f := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(field), "-", "_"))
	return "FASTIAM_OAUTH_" + k + "_" + f
}

func baseOAuthFields(kind string, secretRequired bool, extraPrimary []ConfigFieldDescriptor, defaultScopes []string, defaultAuth, defaultToken, defaultUserInfo, defaultJWKS, defaultIssuer string) []ConfigFieldDescriptor {
	fields := make([]ConfigFieldDescriptor, 0, len(extraPrimary)+11)
	fields = append(fields,
		ConfigFieldDescriptor{
			Key:           "client_id",
			EnvKey:        envVarKey(kind, "client_id"),
			Label:         "Client ID",
			LabelZH:       "客户端 ID (Client ID)",
			Type:          "string",
			Required:      true,
			Placeholder:   "your-oauth-client-id",
			Description:   "OAuth 2.0 Client ID / App ID issued by the provider.",
			DescriptionZH: "第三方平台分配的 OAuth 2.0 Client ID / App ID。",
		},
		ConfigFieldDescriptor{
			Key:           "client_secret",
			EnvKey:        envVarKey(kind, "client_secret"),
			Label:         "Client Secret",
			LabelZH:       "客户端密钥 (Client Secret)",
			Type:          "secret",
			Required:      secretRequired,
			Secret:        true,
			Placeholder:   "••••••••",
			Description:   "OAuth 2.0 Client Secret encrypted at rest with SecretBox AAD.",
			DescriptionZH: "第三方平台分配的 Client Secret，服务端使用 SecretBox AAD 静态加密保存。",
		},
	)
	for _, ef := range extraPrimary {
		if ef.EnvKey == "" {
			ef.EnvKey = envVarKey(kind, ef.Key)
		}
		fields = append(fields, ef)
	}
	fields = append(fields,
		ConfigFieldDescriptor{
			Key:           "redirect_url",
			EnvKey:        envVarKey(kind, "redirect_url"),
			Label:         "Redirect URL",
			LabelZH:       "回调地址 (Redirect URL)",
			Type:          "url",
			Advanced:      true,
			Placeholder:   "https://your-host.example.com/auth/oauth/" + kind + "/callback",
			Description:   "Optional explicit callback URL registered at the provider; leave blank to derive from host base URL.",
			DescriptionZH: "可选：在第三方平台登记的精确回调地址；留空时由宿主基础地址自动拼接。",
		},
		ConfigFieldDescriptor{
			Key:           "scopes",
			EnvKey:        envVarKey(kind, "scopes"),
			Label:         "Scopes",
			LabelZH:       "授权范围 (Scopes)",
			Type:          "string_list",
			Advanced:      true,
			DefaultValue:  strings.Join(defaultScopes, " "),
			Placeholder:   strings.Join(defaultScopes, " "),
			Description:   "Space- or comma-separated OAuth scopes; leave empty to use preset defaults.",
			DescriptionZH: "空格或逗号分隔的 OAuth Scope 列表；留空则使用内置默认值。",
		},
		ConfigFieldDescriptor{
			Key:           "allowed_domains",
			EnvKey:        envVarKey(kind, "allowed_domains"),
			Label:         "Allowed Email Domains",
			LabelZH:       "允许的邮箱域名白名单",
			Type:          "string_list",
			Advanced:      true,
			Placeholder:   "example.com, corp.example.com",
			Description:   "Optional comma-separated email domain allowlist (requires verified email).",
			DescriptionZH: "可选：限制仅允许指定已验证邮箱域名的用户登录或绑定。",
		},
		ConfigFieldDescriptor{
			Key:           "issuer",
			EnvKey:        envVarKey(kind, "issuer"),
			Label:         "Issuer",
			LabelZH:       "签发者标识 (Issuer)",
			Type:          "url",
			Advanced:      true,
			DefaultValue:  defaultIssuer,
			Placeholder:   defaultIssuer,
			Description:   "Optional explicit Issuer identifier override.",
			DescriptionZH: "可选：覆盖默认的 Issuer 标识。",
		},
		ConfigFieldDescriptor{
			Key:           "auth_url",
			EnvKey:        envVarKey(kind, "auth_url"),
			Label:         "Authorization URL",
			LabelZH:       "授权端点 (Auth URL)",
			Type:          "url",
			Advanced:      true,
			DefaultValue:  defaultAuth,
			Placeholder:   defaultAuth,
			Description:   "Optional override for the authorization endpoint URL.",
			DescriptionZH: "可选：覆盖默认的 OAuth 授权跳转地址。",
		},
		ConfigFieldDescriptor{
			Key:           "token_url",
			EnvKey:        envVarKey(kind, "token_url"),
			Label:         "Token URL",
			LabelZH:       "令牌端点 (Token URL)",
			Type:          "url",
			Advanced:      true,
			DefaultValue:  defaultToken,
			Placeholder:   defaultToken,
			Description:   "Optional override for the token exchange endpoint URL.",
			DescriptionZH: "可选：覆盖默认的 Token 交换接口地址。",
		},
		ConfigFieldDescriptor{
			Key:           "user_info_url",
			EnvKey:        envVarKey(kind, "user_info_url"),
			Label:         "UserInfo URL",
			LabelZH:       "用户信息端点 (UserInfo URL)",
			Type:          "url",
			Advanced:      true,
			DefaultValue:  defaultUserInfo,
			Placeholder:   defaultUserInfo,
			Description:   "Optional override for the profile/userinfo endpoint URL.",
			DescriptionZH: "可选：覆盖默认的用户信息接口地址。",
		},
	)
	if defaultJWKS != "" || kind == PresetOIDC || kind == PresetApple || kind == PresetAzureADB2C {
		fields = append(fields, ConfigFieldDescriptor{
			Key:           "jwks_url",
			EnvKey:        envVarKey(kind, "jwks_url"),
			Label:         "JWKS URL",
			LabelZH:       "公钥集地址 (JWKS URL)",
			Type:          "url",
			Advanced:      true,
			DefaultValue:  defaultJWKS,
			Placeholder:   defaultJWKS,
			Description:   "JWKS endpoint used to verify signed OIDC ID tokens.",
			DescriptionZH: "用于校验 OIDC ID Token 签名的 JWKS 公钥地址。",
		})
	}
	return fields
}

type presetBuilder struct {
	kind           string
	name           string
	category       string
	order          int
	ref            string
	protocol       string
	issuer         string
	authURL        string
	tokenURL       string
	userInfoURL    string
	jwksURL        string
	scopes         []string
	pkce           bool
	tokenAuth      string
	scopeSep       string
	consoleURL     string
	docsURL        string
	summary        string
	summaryZH      string
	steps          []string
	stepsZH        []string
	notes          string
	notesZH        string
	secretRequired bool
	extraFields    []ConfigFieldDescriptor
	requiresTenant bool
	defaultTenant  string
	requiresDomain bool
	optionalDomain string
	requiresPolicy bool
	requiresHost   bool
	usesIDToken    bool
	tokenUserOnly  bool
}

func buildSpec(b presetBuilder) presetSpec {
	if b.tokenAuth == "" {
		b.tokenAuth = TokenAuthPost
	}
	if b.scopeSep == "" {
		b.scopeSep = " "
	}
	if b.protocol == "" {
		b.protocol = "oauth2"
	}
	steps := b.steps
	if len(steps) == 0 {
		steps = []string{
			"Open the " + b.name + " developer console and create an OAuth 2.0 application.",
			"Register the FastIAM callback URL as an authorized Redirect URI.",
			"Copy the generated Client ID and Client Secret into FastIAM.",
		}
	}
	stepsZH := b.stepsZH
	if len(stepsZH) == 0 {
		stepsZH = []string{
			"打开 " + b.name + " 开发者控制台并创建 OAuth 2.0 应用。",
			"将 FastIAM 回调地址（Callback / Redirect URI）添加到白名单。",
			"复制生成的 Client ID 与 Client Secret 填入下方参数并启用。",
		}
	}
	desc := PresetDescriptor{
		Kind:               b.kind,
		DisplayName:        b.name,
		Category:           b.category,
		Order:              b.order,
		GolangOAuth2Ref:    b.ref,
		Protocol:           b.protocol,
		DefaultIssuer:      b.issuer,
		DefaultAuthURL:     b.authURL,
		DefaultTokenURL:    b.tokenURL,
		DefaultUserInfoURL: b.userInfoURL,
		DefaultJWKSURL:     b.jwksURL,
		DefaultScopes:      b.scopes,
		DefaultPKCE:        b.pkce,
		TokenAuthMethod:    b.tokenAuth,
		ConsoleURL:         b.consoleURL,
		DocsURL:            b.docsURL,
		Summary:            b.summary,
		SummaryZH:          b.summaryZH,
		SetupSteps:         steps,
		SetupStepsZH:       stepsZH,
		Notes:              b.notes,
		NotesZH:            b.notesZH,
		CallbackPathHint:   "/auth/oauth/" + b.kind + "/callback",
		Fields:             baseOAuthFields(b.kind, b.secretRequired, b.extraFields, b.scopes, b.authURL, b.tokenURL, b.userInfoURL, b.jwksURL, b.issuer),
	}
	return presetSpec{
		desc:           desc,
		scopeSeparator: b.scopeSep,
		requiresTenant: b.requiresTenant,
		defaultTenant:  b.defaultTenant,
		requiresDomain: b.requiresDomain,
		optionalDomain: b.optionalDomain,
		requiresPolicy: b.requiresPolicy,
		requiresHost:   b.requiresHost,
		usesIDToken:    b.usesIDToken,
		tokenUserOnly:  b.tokenUserOnly,
	}
}

// builtinPresetSpecs is ordered strictly by global adoption and real-world OAuth login usage.
var builtinPresetSpecs = []presetSpec{
	// 1. Google
	buildSpec(presetBuilder{
		kind: PresetGoogle, name: "Google", category: "global", order: 10,
		ref: "endpoints.Google", protocol: "oidc",
		issuer: "https://accounts.google.com", authURL: "https://accounts.google.com/o/oauth2/v2/auth",
		tokenURL: "https://oauth2.googleapis.com/token", userInfoURL: "https://openidconnect.googleapis.com/v1/userinfo",
		scopes: []string{"openid", "email", "profile"}, pkce: true, secretRequired: true,
		consoleURL: "https://console.cloud.google.com/apis/credentials",
		docsURL:    "https://developers.google.com/identity/openid-connect/openid-connect",
		summary:    "Global #1 consumer and Workspace OIDC sign-in provider.",
		summaryZH:  "全球使用最广泛的消费级与 Google Workspace OIDC 登录提供方。",
		steps: []string{
			"Open Google Cloud Console -> APIs & Services -> Credentials and configure the OAuth consent screen.",
			"Create an OAuth client ID of type Web application and add the FastIAM callback URL to Authorized redirect URIs.",
			"Copy the Client ID and Client Secret into FastIAM (optional: restrict Workspace domains with allowed_domains).",
		},
		stepsZH: []string{
			"在 Google Cloud Console 的「API 和服务 -> 凭据」中先配置 OAuth 同意屏幕。",
			"创建「Web 应用」类型的 OAuth 客户端 ID，并将 FastIAM 回调地址填入已获授权的重定向 URI。",
			"将生成的 Client ID 和 Client Secret 填入 FastIAM（可选配置 allowed_domains 仅放行企业域名）。",
		},
	}),
	// 2. GitHub
	buildSpec(presetBuilder{
		kind: PresetGitHub, name: "GitHub", category: "developer", order: 20,
		ref: "endpoints.GitHub", protocol: "oauth2",
		issuer: "https://github.com", authURL: "https://github.com/login/oauth/authorize",
		tokenURL: "https://github.com/login/oauth/access_token", userInfoURL: "https://api.github.com/user",
		scopes: []string{"read:user", "user:email"}, pkce: true, secretRequired: true,
		consoleURL: "https://github.com/settings/developers",
		docsURL:    "https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps",
		summary:    "Leading developer OAuth provider with verified primary email lookup.",
		summaryZH:  "主流开发者 OAuth 登录平台，内置 /user/emails 已验证主邮箱查询。",
		steps: []string{
			"Open GitHub Settings -> Developer settings -> OAuth Apps and click New OAuth App.",
			"Set Authorization callback URL to the FastIAM callback URL.",
			"Generate a new Client Secret and copy both Client ID and Client Secret into FastIAM.",
		},
		stepsZH: []string{
			"进入 GitHub Settings -> Developer settings -> OAuth Apps 点击 New OAuth App。",
			"将 Authorization callback URL 设为 FastIAM 回调地址。",
			"生成新的 Client Secret，将 Client ID 与 Client Secret 填入 FastIAM。",
		},
		notes:   "FastIAM never trusts GitHub's public /user email as verified; it queries /user/emails with user:email scope.",
		notesZH: "FastIAM 不会轻信 GitHub /user 的公开邮箱，而是通过 user:email 权限调用 /user/emails 验证主邮箱。",
	}),
	// 3. Microsoft (Entra ID / Azure AD)
	buildSpec(presetBuilder{
		kind: PresetMicrosoft, name: "Microsoft (Entra ID)", category: "enterprise", order: 30,
		ref: "endpoints.AzureAD", protocol: "oidc",
		issuer: "https://login.microsoftonline.com/common/v2.0", authURL: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
		tokenURL: "https://login.microsoftonline.com/common/oauth2/v2.0/token", userInfoURL: "https://graph.microsoft.com/v1.0/me",
		scopes: []string{"openid", "profile", "email", "User.Read"}, pkce: true, secretRequired: true,
		defaultTenant: "common",
		consoleURL:    "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
		docsURL:       "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow",
		summary:       "Microsoft Entra ID (Azure AD) and personal Microsoft accounts via v2.0 endpoints.",
		summaryZH:     "支持 Microsoft Entra ID（原 Azure AD）企业组织与个人微软账号登录。",
		extraFields: []ConfigFieldDescriptor{{
			Key: "tenant", Label: "Tenant ID", LabelZH: "租户 ID (Tenant)", Type: "string",
			DefaultValue: "common", Placeholder: "common | organizations | consumers | <tenant-guid>",
			Description:   "Entra ID tenant: common (default), organizations, consumers, or your directory tenant ID.",
			DescriptionZH: "Entra ID 租户标识：默认 common（企业+个人），也可填 organizations、consumers 或具体租户 GUID。",
		}},
		steps: []string{
			"Open Microsoft Entra Admin Center -> App registrations -> New registration.",
			"Add a Web Redirect URI pointing to the FastIAM callback URL.",
			"Create a Client Secret under Certificates & secrets, and set tenant (common, organizations, consumers, or tenant GUID).",
		},
		stepsZH: []string{
			"在 Microsoft Entra 管理中心进入「应用注册 -> 新建注册」。",
			"在身份验证中添加 Web 类型的重定向 URI 为 FastIAM 回调地址。",
			"在「证书和密码」中创建客户端密码，并根据需要填写租户 ID（默认 common）。",
		},
	}),
	// 4. Apple
	buildSpec(presetBuilder{
		kind: PresetApple, name: "Apple", category: "global", order: 40,
		ref: "endpoints.Apple", protocol: "oidc",
		issuer: "https://appleid.apple.com", authURL: "https://appleid.apple.com/auth/authorize",
		tokenURL: "https://appleid.apple.com/auth/token", jwksURL: defaultAppleJWKSURL,
		scopes: []string{"name", "email"}, pkce: false, secretRequired: true, usesIDToken: true,
		consoleURL: "https://developer.apple.com/account/resources/identifiers/list/serviceId",
		docsURL:    "https://developer.apple.com/documentation/signinwithapplerestapi",
		summary:    "Sign in with Apple using form_post callbacks and RS256 JWKS ID token verification.",
		summaryZH:  "Sign in with Apple，支持 form_post 回调与 Apple JWKS RS256 ID Token 验签。",
		steps: []string{
			"In Apple Developer Portal, create a Services ID (used as Client ID) and enable Sign in with Apple.",
			"Configure your domain and register the FastIAM HTTPS callback URL as Return URL.",
			"Create a Sign in with Apple private key (.p8) and generate a signed ES256 JWT as Client Secret.",
		},
		stepsZH: []string{
			"在 Apple Developer 控制台创建 Services ID（作为 Client ID）并启用 Sign in with Apple。",
			"绑定域名并将 FastIAM HTTPS 回调地址配置为 Return URL。",
			"创建 Sign in with Apple 私钥（.p8）并签发 ES256 JWT 作为 Client Secret（最长有效期 6 个月）。",
		},
		notes:   "Apple uses response_mode=form_post (POST callback) and requires a signed ES256 JWT as client_secret.",
		notesZH: "Apple 使用 response_mode=form_post（POST 回调），且 client_secret 必须是由 .p8 私钥签发的 ES256 JWT。",
	}),
	// 5. Facebook
	buildSpec(presetBuilder{
		kind: PresetFacebook, name: "Facebook", category: "social", order: 50,
		ref: "endpoints.Facebook", protocol: "oauth2", scopeSep: ",",
		issuer: "https://www.facebook.com", authURL: "https://www.facebook.com/v22.0/dialog/oauth",
		tokenURL: "https://graph.facebook.com/v22.0/oauth/access_token",
		userInfoURL: "https://graph.facebook.com/v22.0/me?fields=id,name,email,picture",
		scopes: []string{"email", "public_profile"}, pkce: false, secretRequired: true,
		consoleURL: "https://developers.facebook.com/apps/",
		docsURL:    "https://developers.facebook.com/docs/facebook-login/guides/advanced/manual-flow",
		summary:    "Meta Facebook Login (Graph API v22.0) for consumer applications.",
		summaryZH:  "Meta Facebook Login（Graph API v22.0），广泛用于全球消费级应用登录。",
		steps: []string{
			"Create an app in Meta for Developers and add the Facebook Login product.",
			"Add the FastIAM callback URL under Facebook Login -> Settings -> Valid OAuth Redirect URIs.",
			"Copy App ID as client_id and App Secret as client_secret from App Settings -> Basic.",
		},
		stepsZH: []string{
			"在 Meta for Developers 创建应用并添加 Facebook Login 产品。",
			"在 Facebook Login -> 设置 的「有效 OAuth 跳转 URI」中填入 FastIAM 回调地址。",
			"在应用设置 -> 基本中复制应用编号（App ID -> client_id）与应用密钥（App Secret -> client_secret）。",
		},
	}),
	// 6. WeChat
	buildSpec(presetBuilder{
		kind: PresetWeChat, name: "WeChat (微信)", category: "regional", order: 60,
		protocol: "oauth2", tokenAuth: TokenAuthQuery, scopeSep: ",",
		issuer: "https://open.weixin.qq.com", authURL: "https://open.weixin.qq.com/connect/qrconnect",
		tokenURL: "https://api.weixin.qq.com/sns/oauth2/access_token", userInfoURL: "https://api.weixin.qq.com/sns/userinfo",
		scopes: []string{"snsapi_login"}, pkce: false, secretRequired: true,
		consoleURL: "https://open.weixin.qq.com/",
		docsURL:    "https://developers.weixin.qq.com/doc/oplatform/Website_App/WeChat_Login/Wechat_Login.html",
		summary:    "WeChat Open Platform QR code website login (prefers UnionID when available).",
		summaryZH:  "微信开放平台网站应用扫码登录（优先使用 UnionID 作为稳定主体标识）。",
		steps: []string{
			"Register a Website Application on the WeChat Open Platform and verify your authorization callback domain.",
			"Copy AppID as client_id and AppSecret as client_secret into FastIAM.",
			"Ensure the FastIAM callback URL belongs to the verified callback domain.",
		},
		stepsZH: []string{
			"在微信开放平台创建网站应用并配置授权回调域。",
			"复制 AppID 填入 client_id，复制 AppSecret 填入 client_secret。",
			"确认 FastIAM 回调地址的域名与微信开放平台登记的授权回调域一致。",
		},
		notes:   "WeChat does not provide user emails; FastIAM synthesizes a local placeholder email when auto-registering.",
		notesZH: "微信登录不返回邮箱，自动注册时会生成本地占位邮箱；若需绑定已有账号请使用账号中心自助绑定。",
	}),
	// 7. X (Twitter)
	buildSpec(presetBuilder{
		kind: PresetX, name: "X (Twitter)", category: "social", order: 70,
		ref: "endpoints.X", protocol: "oauth2", tokenAuth: TokenAuthBasic,
		issuer: "https://x.com", authURL: "https://x.com/i/oauth2/authorize",
		tokenURL: "https://api.x.com/2/oauth2/token",
		userInfoURL: "https://api.x.com/2/users/me?user.fields=profile_image_url,username,name",
		scopes: []string{"users.read", "tweet.read"}, pkce: true, secretRequired: false,
		consoleURL: "https://developer.x.com/en/portal/dashboard",
		docsURL:    "https://docs.x.com/resources/fundamentals/authentication/oauth-2-0/user-access-token",
		summary:    "X (formerly Twitter) OAuth 2.0 with mandatory PKCE S256 and HTTP Basic confidential auth.",
		summaryZH:  "X（原 Twitter）OAuth 2.0 登录，强制 PKCE S256，机密客户端采用 Basic Auth。",
		steps: []string{
			"Open X Developer Portal, select your App, and configure User authentication settings (OAuth 2.0).",
			"Choose Web App (confidential client) and register the FastIAM callback URL.",
			"Copy the OAuth 2.0 Client ID and Client Secret into FastIAM (add users.email scope if email access is enabled).",
		},
		stepsZH: []string{
			"进入 X Developer Portal，选择应用并开启 User authentication settings 中的 OAuth 2.0。",
			"应用类型选择 Web App（机密客户端），并添加 FastIAM 回调地址。",
			"复制 OAuth 2.0 Client ID 和 Client Secret 填入 FastIAM（如需邮箱可附加 users.email Scope）。",
		},
		notes:   "X requires PKCE S256; confidential clients authenticate at /2/oauth2/token with HTTP Basic Auth.",
		notesZH: "X 强制要求 PKCE S256，机密客户端换取 Token 时自动使用 HTTP Basic Auth。",
	}),
	// 8. LinkedIn
	buildSpec(presetBuilder{
		kind: PresetLinkedIn, name: "LinkedIn", category: "social", order: 80,
		ref: "endpoints.LinkedIn", protocol: "oidc",
		issuer: "https://www.linkedin.com/oauth", authURL: "https://www.linkedin.com/oauth/v2/authorization",
		tokenURL: "https://www.linkedin.com/oauth/v2/accessToken", userInfoURL: "https://api.linkedin.com/v2/userinfo",
		scopes: []string{"openid", "profile", "email"}, pkce: false, secretRequired: true,
		consoleURL: "https://www.linkedin.com/developers/apps",
		docsURL:    "https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/sign-in-with-linkedin-v2",
		summary:    "Sign in with LinkedIn using OpenID Connect (B2B and professional identities).",
		summaryZH:  "Sign in with LinkedIn（OIDC），适用于 B2B 与职场专业人士身份登录。",
		steps: []string{
			"Create an app in LinkedIn Developers and request the 'Sign In with LinkedIn using OpenID Connect' product.",
			"Under Auth -> OAuth 2.0 settings, add the FastIAM callback URL to Authorized redirect URLs.",
			"Copy Client ID and Primary Client Secret into FastIAM.",
		},
		stepsZH: []string{
			"在 LinkedIn Developers 创建应用，并在 Products 中启用「Sign In with LinkedIn using OpenID Connect」。",
			"在 Auth 标签页的 Authorized redirect URLs 中添加 FastIAM 回调地址。",
			"复制 Client ID 和 Primary Client Secret 填入 FastIAM。",
		},
	}),
	// 9. Discord
	buildSpec(presetBuilder{
		kind: PresetDiscord, name: "Discord", category: "social", order: 90,
		ref: "endpoints.Discord", protocol: "oauth2",
		issuer: "https://discord.com", authURL: "https://discord.com/oauth2/authorize",
		tokenURL: "https://discord.com/api/oauth2/token", userInfoURL: "https://discord.com/api/users/@me",
		scopes: []string{"identify", "email"}, pkce: true, secretRequired: true,
		consoleURL: "https://discord.com/developers/applications",
		docsURL:    "https://discord.com/developers/docs/topics/oauth2",
		summary:    "Discord OAuth2 for developer, gaming, and community applications.",
		summaryZH:  "Discord OAuth2 登录，广泛用于社区、开源项目与游戏应用。",
		steps: []string{
			"Open Discord Developer Portal -> Applications -> New Application.",
			"Navigate to OAuth2 -> General, add the FastIAM callback URL to Redirects.",
			"Copy Client ID and reset/copy Client Secret into FastIAM.",
		},
		stepsZH: []string{
			"进入 Discord Developer Portal 创建新应用（New Application）。",
			"在左侧 OAuth2 页面添加 FastIAM 回调地址到 Redirects。",
			"复制 Client ID 并生成/复制 Client Secret 填入 FastIAM。",
		},
	}),
	// 10. GitLab
	buildSpec(presetBuilder{
		kind: PresetGitLab, name: "GitLab", category: "developer", order: 100,
		ref: "endpoints.GitLab", protocol: "oidc", optionalDomain: "https://gitlab.com",
		issuer: "https://gitlab.com", authURL: "https://gitlab.com/oauth/authorize",
		tokenURL: "https://gitlab.com/oauth/token", userInfoURL: "https://gitlab.com/oauth/userinfo",
		scopes: []string{"openid", "profile", "email"}, pkce: true, secretRequired: true,
		consoleURL: "https://gitlab.com/-/user_settings/applications",
		docsURL:    "https://docs.gitlab.com/ee/integration/openid_connect_provider.html",
		summary:    "GitLab.com and self-hosted GitLab Enterprise OIDC/OAuth2 provider.",
		summaryZH:  "支持 GitLab.com 与私有化部署 GitLab 实例的 OIDC/OAuth2 登录。",
		extraFields: []ConfigFieldDescriptor{{
			Key: "domain", Label: "GitLab Base URL", LabelZH: "GitLab 实例地址 (Domain)", Type: "url",
			DefaultValue: "https://gitlab.com", Placeholder: "https://gitlab.example.com",
			Description:   "Optional self-hosted GitLab base URL (defaults to https://gitlab.com).",
			DescriptionZH: "可选：私有部署 GitLab 基础地址（默认 https://gitlab.com）。",
		}},
		steps: []string{
			"Open GitLab User/Group/Admin Settings -> Applications -> Add new application.",
			"Set Redirect URI to the FastIAM callback URL and check scopes: openid, profile, email.",
			"Copy Application ID (client_id) and Secret (client_secret); optionally set domain for self-hosted GitLab.",
		},
		stepsZH: []string{
			"在 GitLab（个人/群组/管理员设置）-> Applications 中新建应用。",
			"填写 Redirect URI 为 FastIAM 回调地址，并勾选 openid、profile、email 权限。",
			"复制 Application ID（client_id）与 Secret（client_secret）；私有部署可填写 domain。",
		},
	}),
	// 11. Slack
	buildSpec(presetBuilder{
		kind: PresetSlack, name: "Slack", category: "enterprise", order: 110,
		ref: "endpoints.Slack", protocol: "oidc",
		issuer: "https://slack.com", authURL: "https://slack.com/openid/connect/authorize",
		tokenURL: "https://slack.com/api/openid.connect.token", userInfoURL: "https://slack.com/api/openid.connect.userInfo",
		scopes: []string{"openid", "profile", "email"}, pkce: true, secretRequired: true,
		consoleURL: "https://api.slack.com/apps",
		docsURL:    "https://api.slack.com/authentication/sign-in-with-slack",
		summary:    "Sign in with Slack via Slack's OpenID Connect endpoints.",
		summaryZH:  "Sign in with Slack 企业协作身份登录（采用 Slack 官方 OIDC 端点）。",
		steps: []string{
			"Create an app in Slack API Dashboard -> OAuth & Permissions.",
			"Add the FastIAM callback URL under Redirect URLs.",
			"Copy Client ID and Client Secret from Basic Information -> App Credentials.",
		},
		stepsZH: []string{
			"在 Slack API 控制台创建应用，进入 OAuth & Permissions。",
			"在 Redirect URLs 中添加 FastIAM 回调地址并保存。",
			"在 Basic Information -> App Credentials 中复制 Client ID 与 Client Secret。",
		},
		notes:   "Uses Sign in with Slack OIDC endpoints (/openid/connect/*) rather than bot OAuth v2 endpoints so userinfo works reliably.",
		notesZH: "默认采用 Sign in with Slack OIDC 端点（/openid/connect/*），而非 Bot 安装用的 oauth/v2 端点，确保直接获取用户身份。",
	}),
	// 12. Amazon
	buildSpec(presetBuilder{
		kind: PresetAmazon, name: "Amazon", category: "commerce", order: 120,
		ref: "endpoints.Amazon", protocol: "oauth2",
		issuer: "https://www.amazon.com", authURL: "https://www.amazon.com/ap/oa",
		tokenURL: "https://api.amazon.com/auth/o2/token", userInfoURL: "https://api.amazon.com/user/profile",
		scopes: []string{"profile"}, pkce: true, secretRequired: true,
		consoleURL: "https://developer.amazon.com/loginwithamazon/console/site/lwa/overview.html",
		docsURL:    "https://developer.amazon.com/docs/login-with-amazon/authorization-code-grant.html",
		summary:    "Login with Amazon OAuth 2.0 for consumer and retail accounts.",
		summaryZH:  "Login with Amazon（LWA）OAuth 2.0 登录。",
	}),
	// 13. AWS Cognito
	buildSpec(presetBuilder{
		kind: PresetAWSCognito, name: "AWS Cognito", category: "enterprise", order: 130,
		ref: "endpoints.AWSCognito", protocol: "oidc", requiresDomain: true,
		scopes: []string{"openid", "email", "profile"}, pkce: true, secretRequired: false,
		consoleURL: "https://console.aws.amazon.com/cognito/",
		docsURL:    "https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-userpools-server-contract-reference.html",
		summary:    "Amazon Cognito User Pool Hosted UI OIDC/OAuth 2.0 provider.",
		summaryZH:  "Amazon Cognito 用户池托管登录（OIDC / OAuth 2.0），按域名动态生成端点。",
		extraFields: []ConfigFieldDescriptor{{
			Key: "domain", Label: "Cognito Domain URL", LabelZH: "Cognito 域名 (Domain)", Type: "url", Required: true,
			Placeholder:   "https://my-app.auth.us-east-1.amazoncognito.com",
			Description:   "Full HTTPS Cognito User Pool domain URL (e.g. https://<prefix>.auth.<region>.amazoncognito.com).",
			DescriptionZH: "Cognito 用户池完整 HTTPS 域名（如 https://<prefix>.auth.<region>.amazoncognito.com）。",
		}},
		steps: []string{
			"In AWS Cognito, open your User Pool -> App integration and configure a Cognito or custom domain.",
			"Create an App client, enable Authorization code grant + openid/email/profile scopes, and add the FastIAM callback URL.",
			"Enter the full Cognito Domain URL, App Client ID, and optional App Client Secret into FastIAM.",
		},
		stepsZH: []string{
			"在 AWS Cognito 用户池的「应用集成」中配置托管域名或自定义域名。",
			"创建应用客户端，启用授权码模式及 openid/email/profile Scope，并添加 FastIAM 回调地址。",
			"在 FastIAM 中填写完整 Cognito Domain URL、Client ID 与可选的 Client Secret。",
		},
	}),
	// 14. Azure AD B2C
	buildSpec(presetBuilder{
		kind: PresetAzureADB2C, name: "Azure AD B2C", category: "enterprise", order: 140,
		ref: "endpoints.AzureADB2CEndpoint", protocol: "oidc",
		requiresTenant: true, requiresPolicy: true, usesIDToken: true,
		scopes: []string{"openid", "profile", "email"}, pkce: true, secretRequired: true,
		consoleURL: "https://portal.azure.com/#blade/Microsoft_AAD_B2CAdmin/TenantManagementMenuBlade",
		docsURL:    "https://learn.microsoft.com/en-us/azure/active-directory-b2c/tokens-overview#endpoints",
		summary:    "Microsoft Azure AD B2C customer identity user-flow OIDC provider.",
		summaryZH:  "Microsoft Azure AD B2C 客户身份认证，按 Tenant 与 User Flow Policy 动态构造端点。",
		extraFields: []ConfigFieldDescriptor{
			{
				Key: "tenant", Label: "B2C Tenant Name", LabelZH: "B2C 租户名 (Tenant)", Type: "string", Required: true,
				Placeholder:   "contoso",
				Description:   "Azure AD B2C tenant short name (without .onmicrosoft.com or .b2clogin.com).",
				DescriptionZH: "Azure AD B2C 租户短名称（不含 .onmicrosoft.com 或 .b2clogin.com）。",
			},
			{
				Key: "policy", Label: "User Flow / Policy", LabelZH: "用户流策略 (Policy)", Type: "string", Required: true,
				Placeholder:   "B2C_1_SignUpSignIn",
				Description:   "Azure AD B2C User Flow or custom policy name (e.g. B2C_1_SignUpSignIn).",
				DescriptionZH: "Azure AD B2C 用户流或自定义策略名（如 B2C_1_SignUpSignIn）。",
			},
		},
		notes:   "Azure AD B2C returns claims in the signed id_token verified via JWKS. Set issuer explicitly to match your B2C tenant GUID issuer (from the B2C OpenID configuration metadata).",
		notesZH: "Azure AD B2C 默认不提供 /userinfo 端点，FastIAM 通过 JWKS 校验签名 id_token；请在高级设置中将 issuer 设为 B2C 发现文档中的实际签发者地址（含租户 GUID）。",
	}),
	// 15. QQ
	buildSpec(presetBuilder{
		kind: PresetQQ, name: "QQ", category: "regional", order: 150,
		ref: "endpoints.QQ", protocol: "oauth2", tokenAuth: TokenAuthQuery,
		issuer: "https://graph.qq.com", authURL: "https://graph.qq.com/oauth2.0/authorize",
		tokenURL: "https://graph.qq.com/oauth2.0/token", userInfoURL: "https://graph.qq.com/user/get_user_info",
		scopes: []string{"get_user_info"}, pkce: false, secretRequired: true,
		consoleURL: "https://connect.qq.com/",
		docsURL:    "https://wiki.connect.qq.com/%e5%bc%80%e5%8f%91%e6%94%bb%e7%95%a5_server-side",
		summary:    "Tencent QQ Connect OAuth 2.0 login (OpenID + user profile).",
		summaryZH:  "腾讯 QQ 互联 OAuth 2.0 网站登录（内置 OpenID 解析与用户信息拉取）。",
		steps: []string{
			"Register a Website Application on QQ Connect (connect.qq.com) and configure your callback URL.",
			"Copy APP ID as client_id and APP Key as client_secret into FastIAM.",
		},
		stepsZH: []string{
			"在 QQ 互联平台创建网站应用并配置回调地址。",
			"将 APP ID 填入 client_id，将 APP Key 填入 client_secret。",
		},
	}),
	// 16. LINE
	buildSpec(presetBuilder{
		kind: PresetLine, name: "LINE", category: "regional", order: 160,
		ref: "endpoints.Line", protocol: "oidc",
		issuer: "https://access.line.me", authURL: "https://access.line.me/oauth2/v2.1/authorize",
		tokenURL: "https://api.line.me/oauth2/v2.1/token", userInfoURL: "https://api.line.me/v2/profile",
		scopes: []string{"profile", "openid", "email"}, pkce: true, secretRequired: true,
		consoleURL: "https://developers.line.biz/console/",
		docsURL:    "https://developers.line.biz/en/docs/line-login/integrate-line-login/",
		summary:    "LINE Login v2.1 widely used across Japan, Taiwan, and Southeast Asia.",
		summaryZH:  "LINE Login v2.1，广泛用于日本、台湾及东南亚地区应用登录。",
		steps: []string{
			"Create a LINE Login channel in LINE Developers Console and enable Web app.",
			"Add the FastIAM callback URL under LINE Login -> Callback URL.",
			"Copy Channel ID (client_id) and Channel Secret (client_secret) from Basic settings.",
		},
		stepsZH: []string{
			"在 LINE Developers 控制台创建 LINE Login 频道并启用 Web app。",
			"在 LINE Login 标签页中配置 Callback URL 为 FastIAM 回调地址。",
			"在 Basic settings 中复制 Channel ID（client_id）与 Channel Secret（client_secret）。",
		},
	}),
	// 17. Kakao
	buildSpec(presetBuilder{
		kind: PresetKakao, name: "Kakao", category: "regional", order: 170,
		ref: "endpoints.KaKao", protocol: "oauth2",
		issuer: "https://kauth.kakao.com", authURL: "https://kauth.kakao.com/oauth/authorize",
		tokenURL: "https://kauth.kakao.com/oauth/token", userInfoURL: "https://kapi.kakao.com/v2/user/me",
		scopes: []string{"profile_nickname", "profile_image", "account_email"}, pkce: true, secretRequired: false,
		consoleURL: "https://developers.kakao.com/console/app",
		docsURL:    "https://developers.kakao.com/docs/latest/en/kakaologin/rest-api",
		summary:    "Kakao Login OAuth 2.0, the dominant identity provider in South Korea.",
		summaryZH:  "Kakao Login OAuth 2.0，韩国主流第三方登录平台。",
		steps: []string{
			"Create an app in Kakao Developers, enable Kakao Login, and register the FastIAM callback URL in Redirect URI.",
			"Configure Consent Items (profile_nickname, profile_image, account_email).",
			"Copy REST API Key as client_id and optional Client Secret (from Kakao Login -> Security) into FastIAM.",
		},
		stepsZH: []string{
			"在 Kakao Developers 创建应用，启用 Kakao Login 并添加 FastIAM 回调地址到 Redirect URI。",
			"在 Consent Items 中按需开启 profile_nickname、profile_image、account_email。",
			"将 REST API Key 填入 client_id，如已开启 Security 密钥则一并填入 client_secret。",
		},
	}),
	// 18. Naver
	buildSpec(presetBuilder{
		kind: PresetNaver, name: "Naver", category: "regional", order: 180,
		ref: "endpoints.Naver", protocol: "oauth2",
		issuer: "https://nid.naver.com", authURL: "https://nid.naver.com/oauth2.0/authorize",
		tokenURL: "https://nid.naver.com/oauth2.0/token", userInfoURL: "https://openapi.naver.com/v1/nid/me",
		pkce: false, secretRequired: true,
		consoleURL: "https://developers.naver.com/apps/#/register",
		docsURL:    "https://developers.naver.com/docs/login/devguide/devguide.md",
		summary:    "Naver Login OAuth 2.0 for South Korean web and mobile services.",
		summaryZH:  "Naver 开放平台 OAuth 2.0 登录，韩国主流门户身份提供方。",
	}),
	// 19. PayPal
	buildSpec(presetBuilder{
		kind: PresetPayPal, name: "PayPal", category: "commerce", order: 190,
		ref: "endpoints.PayPal", protocol: "oidc", tokenAuth: TokenAuthBasic,
		issuer: "https://www.paypal.com", authURL: "https://www.paypal.com/webapps/auth/protocol/openidconnect/v1/authorize",
		tokenURL: "https://api.paypal.com/v1/identity/openidconnect/tokenservice",
		userInfoURL: "https://api.paypal.com/v1/identity/openidconnect/userinfo?schema=paypalv1.1",
		scopes: []string{"openid", "profile", "email"}, pkce: false, secretRequired: true,
		consoleURL: "https://developer.paypal.com/dashboard/applications/live",
		docsURL:    "https://developer.paypal.com/docs/log-in-with-paypal/",
		summary:    "Log in with PayPal OIDC (override endpoints for Sandbox testing).",
		summaryZH:  "Log in with PayPal（OIDC），支持覆盖端点切换至 PayPal Sandbox 环境。",
		notes:      "For PayPal Sandbox, override auth_url/token_url/user_info_url to https://www.sandbox.paypal.com/... and https://api.sandbox.paypal.com/...",
		notesZH:    "若需对接 PayPal Sandbox，请在高级端点中覆盖为 sandbox.paypal.com 与 api.sandbox.paypal.com 对应地址。",
	}),
	// 20. Yahoo
	buildSpec(presetBuilder{
		kind: PresetYahoo, name: "Yahoo", category: "global", order: 200,
		ref: "endpoints.Yahoo", protocol: "oidc", tokenAuth: TokenAuthBasic,
		issuer: "https://api.login.yahoo.com", authURL: "https://api.login.yahoo.com/oauth2/request_auth",
		tokenURL: "https://api.login.yahoo.com/oauth2/get_token", userInfoURL: "https://api.login.yahoo.com/openid/v1/userinfo",
		scopes: []string{"openid", "profile", "email"}, pkce: true, secretRequired: true,
		consoleURL: "https://developer.yahoo.com/apps/",
		docsURL:    "https://developer.yahoo.com/oauth2/guide/openid_connect/",
		summary:    "Yahoo OpenID Connect authentication for global email and portal users.",
		summaryZH:  "Yahoo OpenID Connect 身份登录。",
	}),
	// 21. Spotify
	buildSpec(presetBuilder{
		kind: PresetSpotify, name: "Spotify", category: "lifestyle", order: 210,
		ref: "endpoints.Spotify", protocol: "oauth2", tokenAuth: TokenAuthBasic,
		issuer: "https://accounts.spotify.com", authURL: "https://accounts.spotify.com/authorize",
		tokenURL: "https://accounts.spotify.com/api/token", userInfoURL: "https://api.spotify.com/v1/me",
		scopes: []string{"user-read-email", "user-read-private"}, pkce: true, secretRequired: true,
		consoleURL: "https://developer.spotify.com/dashboard",
		docsURL:    "https://developer.spotify.com/documentation/web-api/tutorials/code-flow",
		summary:    "Spotify Accounts OAuth 2.0 with PKCE S256 and HTTP Basic token auth.",
		summaryZH:  "Spotify OAuth 2.0 账号登录（支持 PKCE S256 与 Basic Auth）。",
	}),
	// 22. Twitch
	buildSpec(presetBuilder{
		kind: PresetTwitch, name: "Twitch", category: "social", order: 220,
		ref: "endpoints.Twitch", protocol: "oidc",
		issuer: "https://id.twitch.tv/oauth2", authURL: "https://id.twitch.tv/oauth2/authorize",
		tokenURL: "https://id.twitch.tv/oauth2/token", userInfoURL: "https://id.twitch.tv/oauth2/userinfo",
		scopes: []string{"openid", "user:read:email"}, pkce: true, secretRequired: true,
		consoleURL: "https://dev.twitch.tv/console/apps",
		docsURL:    "https://dev.twitch.tv/docs/authentication/getting-tokens-oidc/",
		summary:    "Twitch OpenID Connect authentication for creator and gaming platforms.",
		summaryZH:  "Twitch OpenID Connect 身份认证，广泛用于直播、创作者与游戏生态。",
	}),
	// 23. Bitbucket
	buildSpec(presetBuilder{
		kind: PresetBitbucket, name: "Bitbucket", category: "developer", order: 230,
		ref: "endpoints.Bitbucket", protocol: "oauth2", tokenAuth: TokenAuthBasic,
		issuer: "https://bitbucket.org", authURL: "https://bitbucket.org/site/oauth2/authorize",
		tokenURL: "https://bitbucket.org/site/oauth2/access_token", userInfoURL: "https://api.bitbucket.org/2.0/user",
		scopes: []string{"account", "email"}, pkce: true, secretRequired: true,
		consoleURL: "https://bitbucket.org/account/settings/oauth-consumers/",
		docsURL:    "https://support.atlassian.com/bitbucket-cloud/docs/use-oauth-on-bitbucket-cloud/",
		summary:    "Bitbucket Cloud OAuth 2.0 with confirmed primary email lookup.",
		summaryZH:  "Atlassian Bitbucket Cloud OAuth 2.0 登录，内置 /2.0/user/emails 已确认主邮箱拉取。",
	}),
	// 24. Zoom
	buildSpec(presetBuilder{
		kind: PresetZoom, name: "Zoom", category: "enterprise", order: 240,
		ref: "endpoints.Zoom", protocol: "oauth2", tokenAuth: TokenAuthBasic,
		issuer: "https://zoom.us", authURL: "https://zoom.us/oauth/authorize",
		tokenURL: "https://zoom.us/oauth/token", userInfoURL: "https://api.zoom.us/v2/users/me",
		scopes: []string{"user:read:user"}, pkce: true, secretRequired: true,
		consoleURL: "https://marketplace.zoom.us/develop/create",
		docsURL:    "https://developers.zoom.us/docs/integrations/oauth/",
		summary:    "Zoom Workplace OAuth 2.0 using HTTP Basic token authentication.",
		summaryZH:  "Zoom 企业视频协作平台 OAuth 2.0 登录（Token 端点自动采用 Basic Auth）。",
	}),
	// 25. Dropbox
	buildSpec(presetBuilder{
		kind: PresetDropbox, name: "Dropbox", category: "enterprise", order: 250,
		ref: "endpoints.Dropbox", protocol: "oauth2",
		issuer: "https://www.dropbox.com", authURL: "https://www.dropbox.com/oauth2/authorize",
		tokenURL: "https://api.dropboxapi.com/oauth2/token", userInfoURL: "https://api.dropboxapi.com/2/users/get_current_account",
		scopes: []string{"account_info.read"}, pkce: true, secretRequired: true,
		consoleURL: "https://www.dropbox.com/developers/apps",
		docsURL:    "https://developers.dropbox.com/oauth-guide",
		summary:    "Dropbox OAuth 2.0 (automatically invokes POST RPC get_current_account).",
		summaryZH:  "Dropbox OAuth 2.0 登录（自动使用 POST null RPC 调用 get_current_account）。",
	}),
	// 26. Instagram
	buildSpec(presetBuilder{
		kind: PresetInstagram, name: "Instagram", category: "social", order: 260,
		ref: "endpoints.Instagram", protocol: "oauth2", scopeSep: ",",
		issuer: "https://api.instagram.com", authURL: "https://api.instagram.com/oauth/authorize",
		tokenURL: "https://api.instagram.com/oauth/access_token",
		userInfoURL: "https://graph.instagram.com/v21.0/me?fields=user_id,id,username,name,profile_picture_url",
		scopes: []string{"instagram_business_basic"}, pkce: false, secretRequired: true,
		consoleURL: "https://developers.facebook.com/apps/",
		docsURL:    "https://developers.facebook.com/docs/instagram-platform/instagram-api-with-instagram-login/",
		summary:    "Instagram API with Instagram Login OAuth 2.0.",
		summaryZH:  "Instagram API with Instagram Login OAuth 2.0 登录。",
	}),
	// 27. Pinterest
	buildSpec(presetBuilder{
		kind: PresetPinterest, name: "Pinterest", category: "social", order: 270,
		ref: "endpoints.Pinterest", protocol: "oauth2", tokenAuth: TokenAuthBasic, scopeSep: ",",
		issuer: "https://www.pinterest.com", authURL: "https://www.pinterest.com/oauth/",
		tokenURL: "https://api.pinterest.com/v5/oauth/token", userInfoURL: "https://api.pinterest.com/v5/user_account",
		scopes: []string{"user_accounts:read"}, pkce: false, secretRequired: true,
		consoleURL: "https://developers.pinterest.com/apps/",
		docsURL:    "https://developers.pinterest.com/docs/getting-started/set-up-authentication-and-authorization/",
		summary:    "Pinterest API v5 OAuth 2.0 with HTTP Basic token exchange.",
		summaryZH:  "Pinterest API v5 OAuth 2.0 登录。",
	}),
	// 28. Shopify
	buildSpec(presetBuilder{
		kind: PresetShopify, name: "Shopify", category: "commerce", order: 280,
		ref: "endpoints.Shopify", protocol: "oauth2", requiresHost: true, scopeSep: ",",
		scopes: []string{"read_orders"}, pkce: false, secretRequired: true,
		consoleURL: "https://partners.shopify.com/",
		docsURL:    "https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens/authorization-code-grant",
		summary:    "Shopify store OAuth 2.0 parameterized by merchant shop host.",
		summaryZH:  "Shopify 店铺 OAuth 2.0，按店铺域名（Host）动态生成端点。",
		extraFields: []ConfigFieldDescriptor{{
			Key: "host", Label: "Shop Hostname", LabelZH: "店铺域名 (Host)", Type: "string", Required: true,
			Placeholder:   "my-store.myshopify.com",
			Description:   "Shopify store hostname without https:// prefix (e.g. my-store.myshopify.com).",
			DescriptionZH: "Shopify 店铺主机名，不含 https:// 前缀（如 my-store.myshopify.com）。",
		}},
		notes:   "Prefers associated_user from online access mode token responses and falls back to /admin/api/2025-01/shop.json.",
		notesZH: "若令牌响应包含 online 模式的 associated_user 则优先提取，否则回退读取 /admin/api/2025-01/shop.json。",
	}),
	// 29. eBay
	buildSpec(presetBuilder{
		kind: PresetEbay, name: "eBay", category: "commerce", order: 290,
		ref: "endpoints.Endpoint", protocol: "oauth2", tokenAuth: TokenAuthBasic,
		issuer: "https://auth.ebay.com", authURL: "https://auth.ebay.com/oauth2/authorize",
		tokenURL: "https://api.ebay.com/identity/v1/oauth2/token", userInfoURL: "https://apiz.ebay.com/commerce/identity/v1/user/",
		scopes: []string{"https://api.ebay.com/oauth/api_scope/commerce.identity.readonly"}, pkce: false, secretRequired: true,
		consoleURL: "https://developer.ebay.com/my/keys",
		docsURL:    "https://developer.ebay.com/api-docs/static/authorization_guide_landing.html",
		summary:    "eBay Identity API OAuth 2.0 (Client ID = App ID, Client Secret = Cert ID, Redirect URL = RuName).",
		summaryZH:  "eBay Identity OAuth 2.0（注意 eBay 的 redirect_url 为控制台生成的 RuName）。",
		notes:      "eBay uses HTTP Basic Auth (App ID : Cert ID) and may require the eBay RuName as redirect_url depending on app configuration.",
		notesZH:    "eBay Token 端点采用 Basic Auth（App ID : Cert ID），部分场景需在 eBay 开发者后台核对 RuName 与回调地址。",
	}),
	// 30. VK (VKontakte)
	buildSpec(presetBuilder{
		kind: PresetVK, name: "VK (VKontakte)", category: "regional", order: 300,
		ref: "endpoints.Vk", protocol: "oauth2", scopeSep: ",",
		issuer: "https://oauth.vk.com", authURL: "https://oauth.vk.com/authorize",
		tokenURL: "https://oauth.vk.com/access_token",
		userInfoURL: "https://api.vk.com/method/users.get?v=5.199&fields=photo_200,screen_name",
		scopes: []string{"email"}, pkce: false, secretRequired: true,
		consoleURL: "https://dev.vk.com/admin/apps-list",
		docsURL:    "https://dev.vk.com/en/api/access-token/authcode-flow-user",
		summary:    "VKontakte OAuth 2.0 widely used in Russia and CIS regions.",
		summaryZH:  "VK (VKontakte) OAuth 2.0，俄语区主流社交登录平台。",
	}),
	// 31. Yandex
	buildSpec(presetBuilder{
		kind: PresetYandex, name: "Yandex", category: "regional", order: 310,
		ref: "endpoints.Yandex", protocol: "oauth2",
		issuer: "https://oauth.yandex.com", authURL: "https://oauth.yandex.com/authorize",
		tokenURL: "https://oauth.yandex.com/token", userInfoURL: "https://login.yandex.ru/info?format=json",
		scopes: []string{"login:email", "login:info", "login:avatar"}, pkce: true, secretRequired: true,
		consoleURL: "https://oauth.yandex.com/",
		docsURL:    "https://yandex.com/dev/id/doc/en/",
		summary:    "Yandex ID OAuth 2.0 using OAuth header authentication on login.yandex.ru/info.",
		summaryZH:  "Yandex ID OAuth 2.0 登录（用户信息端点自动携带 OAuth 认证头）。",
	}),
	// 32. Battle.net
	buildSpec(presetBuilder{
		kind: PresetBattlenet, name: "Battle.net", category: "lifestyle", order: 320,
		ref: "endpoints.Battlenet", protocol: "oidc", tokenAuth: TokenAuthBasic,
		issuer: "https://oauth.battle.net", authURL: "https://battle.net/oauth/authorize",
		tokenURL: "https://battle.net/oauth/token", userInfoURL: "https://oauth.battle.net/oauth/userinfo",
		scopes: []string{"openid"}, pkce: false, secretRequired: true,
		consoleURL: "https://develop.battle.net/access/clients",
		docsURL:    "https://develop.battle.net/documentation/guides/using-oauth/authorization-code-flow",
		summary:    "Blizzard Battle.net OAuth 2.0 returning account ID and BattleTag.",
		summaryZH:  "暴雪 Battle.net OAuth 2.0 登录（返回账号 ID 与 BattleTag，不提供邮箱）。",
	}),
	// 33. Stack Overflow
	buildSpec(presetBuilder{
		kind: PresetStackOverflow, name: "Stack Overflow", category: "developer", order: 330,
		ref: "endpoints.StackOverflow", protocol: "oauth2",
		issuer: "https://stackoverflow.com", authURL: "https://stackoverflow.com/oauth",
		tokenURL: "https://stackoverflow.com/oauth/access_token",
		userInfoURL: "https://api.stackexchange.com/2.3/me?site=stackoverflow",
		pkce: false, secretRequired: true,
		consoleURL: "https://stackapps.com/apps/oauth/register",
		docsURL:    "https://api.stackexchange.com/docs/authentication",
		summary:    "Stack Exchange / Stack Overflow OAuth 2.0 for developer communities.",
		summaryZH:  "Stack Overflow / Stack Exchange 开发者社区 OAuth 2.0 登录。",
		extraFields: []ConfigFieldDescriptor{{
			Key: "api_key", Label: "Stack Apps Key", LabelZH: "Stack Apps Key (API Key)", Type: "string", Required: true,
			Placeholder:   "your-stackapps-key",
			Description:   "Application key from Stack Apps registration, appended to /2.3/me requests.",
			DescriptionZH: "在 Stack Apps 注册应用后分配的 Key，请求 /2.3/me 时必需携带。",
		}},
	}),
	// 34. Asana
	buildSpec(presetBuilder{
		kind: PresetAsana, name: "Asana", category: "enterprise", order: 340,
		ref: "endpoints.Asana", protocol: "oidc",
		issuer: "https://app.asana.com", authURL: "https://app.asana.com/-/oauth_authorize",
		tokenURL: "https://app.asana.com/-/oauth_token", userInfoURL: "https://app.asana.com/api/1.0/users/me",
		scopes: []string{"openid", "profile", "email"}, pkce: true, secretRequired: true,
		consoleURL: "https://app.asana.com/0/my-apps",
		docsURL:    "https://developers.asana.com/docs/oauth",
		summary:    "Asana OAuth 2.0 / OpenID Connect for work-management teams.",
		summaryZH:  "Asana 团队协作平台 OAuth 2.0 / OIDC 登录。",
	}),
	// 35. Patreon
	buildSpec(presetBuilder{
		kind: PresetPatreon, name: "Patreon", category: "social", order: 350,
		ref: "endpoints.Patreon", protocol: "oauth2",
		issuer: "https://www.patreon.com", authURL: "https://www.patreon.com/oauth2/authorize",
		tokenURL: "https://www.patreon.com/api/oauth2/token",
		userInfoURL: "https://www.patreon.com/api/oauth2/v2/identity?fields%5Buser%5D=email,full_name,image_url,is_email_verified",
		scopes: []string{"identity", "identity[email]"}, pkce: false, secretRequired: true,
		consoleURL: "https://www.patreon.com/portal/registration/register-clients",
		docsURL:    "https://docs.patreon.com/#oauth",
		summary:    "Patreon API v2 OAuth 2.0 for creator and membership apps.",
		summaryZH:  "Patreon API v2 创作者会员平台 OAuth 2.0 登录。",
	}),
	// 36. Uber
	buildSpec(presetBuilder{
		kind: PresetUber, name: "Uber", category: "lifestyle", order: 360,
		ref: "endpoints.Uber", protocol: "oauth2",
		issuer: "https://login.uber.com", authURL: "https://login.uber.com/oauth/v2/authorize",
		tokenURL: "https://login.uber.com/oauth/v2/token", userInfoURL: "https://api.uber.com/v1.2/me",
		scopes: []string{"profile"}, pkce: false, secretRequired: true,
		consoleURL: "https://developer.uber.com/dashboard/",
		docsURL:    "https://developer.uber.com/docs/riders/guides/authentication/user-access-token",
		summary:    "Uber OAuth 2.0 user profile authentication.",
		summaryZH:  "Uber OAuth 2.0 用户身份登录。",
	}),
	// 37. Coinbase
	buildSpec(presetBuilder{
		kind: PresetCoinbase, name: "Coinbase", category: "commerce", order: 370,
		ref: "endpoints.Coinbase", protocol: "oauth2",
		issuer: "https://login.coinbase.com", authURL: "https://login.coinbase.com/oauth2/auth",
		tokenURL: "https://login.coinbase.com/oauth2/token", userInfoURL: "https://api.coinbase.com/v2/user",
		scopes: []string{"wallet:user:read", "wallet:user:email"}, pkce: true, secretRequired: true,
		consoleURL: "https://portal.cdp.coinbase.com/",
		docsURL:    "https://docs.cdp.coinbase.com/coinbase-app/docs/coinbase-app-reference",
		summary:    "Coinbase OAuth 2.0 identity authentication.",
		summaryZH:  "Coinbase OAuth 2.0 身份登录。",
	}),
	// 38. Strava
	buildSpec(presetBuilder{
		kind: PresetStrava, name: "Strava", category: "lifestyle", order: 380,
		ref: "endpoints.Strava", protocol: "oauth2", scopeSep: ",",
		issuer: "https://www.strava.com", authURL: "https://www.strava.com/oauth/authorize",
		tokenURL: "https://www.strava.com/oauth/token", userInfoURL: "https://www.strava.com/api/v3/athlete",
		scopes: []string{"read"}, pkce: false, secretRequired: true,
		consoleURL: "https://www.strava.com/settings/api",
		docsURL:    "https://developers.strava.com/docs/authentication/",
		summary:    "Strava athlete OAuth 2.0 authentication.",
		summaryZH:  "Strava 运动社区 OAuth 2.0 登录。",
	}),
	// 39. Fitbit
	buildSpec(presetBuilder{
		kind: PresetFitbit, name: "Fitbit", category: "lifestyle", order: 390,
		ref: "endpoints.Fitbit", protocol: "oauth2", tokenAuth: TokenAuthBasic,
		issuer: "https://www.fitbit.com", authURL: "https://www.fitbit.com/oauth2/authorize",
		tokenURL: "https://api.fitbit.com/oauth2/token", userInfoURL: "https://api.fitbit.com/1/user/-/profile.json",
		scopes: []string{"profile"}, pkce: true, secretRequired: true,
		consoleURL: "https://dev.fitbit.com/apps",
		docsURL:    "https://dev.fitbit.com/build/reference/web-api/authorization/authorize/",
		summary:    "Fitbit OAuth 2.0 with PKCE S256 and HTTP Basic token exchange.",
		summaryZH:  "Fitbit 健康设备平台 OAuth 2.0 登录（PKCE S256 + Basic Auth）。",
	}),
	// 40. Mailchimp
	buildSpec(presetBuilder{
		kind: PresetMailchimp, name: "Mailchimp", category: "enterprise", order: 400,
		ref: "endpoints.Mailchimp", protocol: "oauth2",
		issuer: "https://login.mailchimp.com", authURL: "https://login.mailchimp.com/oauth2/authorize",
		tokenURL: "https://login.mailchimp.com/oauth2/token", userInfoURL: "https://login.mailchimp.com/oauth2/metadata",
		pkce: false, secretRequired: true,
		consoleURL: "https://admin.mailchimp.com/account/oauth2/",
		docsURL:    "https://mailchimp.com/developer/marketing/guides/access-user-data-oauth-2/",
		summary:    "Mailchimp OAuth 2.0 resolving account metadata and datacenter info.",
		summaryZH:  "Mailchimp OAuth 2.0 登录，自动通过 /oauth2/metadata 获取账号信息。",
	}),
	// 41. Heroku
	buildSpec(presetBuilder{
		kind: PresetHeroku, name: "Heroku", category: "developer", order: 410,
		ref: "endpoints.Heroku", protocol: "oauth2",
		issuer: "https://id.heroku.com", authURL: "https://id.heroku.com/oauth/authorize",
		tokenURL: "https://id.heroku.com/oauth/token", userInfoURL: "https://api.heroku.com/account",
		scopes: []string{"identity"}, pkce: false, secretRequired: true,
		consoleURL: "https://dashboard.heroku.com/account/applications",
		docsURL:    "https://devcenter.heroku.com/articles/oauth",
		summary:    "Heroku OAuth 2.0 (sends versioned v3 Accept header to /account).",
		summaryZH:  "Heroku OAuth 2.0 登录（自动附带 v3 Accept 请求头读取 /account）。",
	}),
	// 42. Pipedrive
	buildSpec(presetBuilder{
		kind: PresetPipedrive, name: "Pipedrive", category: "enterprise", order: 420,
		ref: "endpoints.Pipedrive", protocol: "oauth2", tokenAuth: TokenAuthBasic,
		issuer: "https://oauth.pipedrive.com", authURL: "https://oauth.pipedrive.com/oauth/authorize",
		tokenURL: "https://oauth.pipedrive.com/oauth/token", userInfoURL: "https://api.pipedrive.com/v1/users/me",
		scopes: []string{"users:read"}, pkce: false, secretRequired: true,
		consoleURL: "https://developers.pipedrive.com/",
		docsURL:    "https://pipedrive.readme.io/docs/marketplace-oauth-authorization",
		summary:    "Pipedrive CRM OAuth 2.0 with HTTP Basic token exchange.",
		summaryZH:  "Pipedrive CRM OAuth 2.0 账号登录。",
	}),
	// 43. Mail.ru
	buildSpec(presetBuilder{
		kind: PresetMailru, name: "Mail.ru", category: "regional", order: 430,
		ref: "endpoints.Mailru", protocol: "oauth2", tokenAuth: TokenAuthBasic,
		issuer: "https://o2.mail.ru", authURL: "https://o2.mail.ru/login",
		tokenURL: "https://o2.mail.ru/token", userInfoURL: "https://oauth.mail.ru/userinfo",
		scopes: []string{"userinfo"}, pkce: false, secretRequired: true,
		consoleURL: "https://o2.mail.ru/app/",
		docsURL:    "https://o2.mail.ru/docs",
		summary:    "Mail.ru OAuth 2.0 identity provider for Russian/CIS portal accounts.",
		summaryZH:  "Mail.ru 邮箱门户 OAuth 2.0 登录。",
	}),
	// 44. Odnoklassniki (OK.ru)
	buildSpec(presetBuilder{
		kind: PresetOdnoklassniki, name: "Odnoklassniki (OK.ru)", category: "regional", order: 440,
		ref: "endpoints.Odnoklassniki", protocol: "oauth2",
		issuer: "https://www.odnoklassniki.ru", authURL: "https://www.odnoklassniki.ru/oauth/authorize",
		tokenURL: "https://api.odnoklassniki.ru/oauth/token.do", userInfoURL: "https://api.ok.ru/fb.do",
		scopes: []string{"VALUABLE_ACCESS", "GET_EMAIL"}, pkce: false, secretRequired: true,
		consoleURL: "https://ok.ru/devaccess",
		docsURL:    "https://apiok.ru/en/ext/oauth/",
		summary:    "Odnoklassniki (OK.ru) OAuth 2.0 with signed users.getCurrentUser lookup.",
		summaryZH:  "Odnoklassniki（OK.ru）OAuth 2.0 登录，内置 fb.do 请求签名。",
		extraFields: []ConfigFieldDescriptor{{
			Key: "api_key", Label: "Application Public Key", LabelZH: "应用公钥 (Application Key)", Type: "string", Required: true,
			Placeholder:   "CBA...ABABABA",
			Description:   "OK.ru public application_key used to sign users.getCurrentUser requests.",
			DescriptionZH: "OK.ru 分配的应用公钥（application_key），用于签名 users.getCurrentUser 请求。",
		}},
	}),
	// 45. Rakuten
	buildSpec(presetBuilder{
		kind: PresetRakuten, name: "Rakuten", category: "regional", order: 450,
		ref: "endpoints.Rakuten", protocol: "oidc", tokenAuth: TokenAuthBasic,
		issuer: "https://app.rakuten.co.jp", authURL: "https://app.rakuten.co.jp/services/authorize",
		tokenURL: "https://app.rakuten.co.jp/services/token", userInfoURL: "https://login.account.rakuten.com/oauth2/v1/userinfo",
		scopes: []string{"openid", "profile", "email"}, pkce: false, secretRequired: true,
		consoleURL: "https://webservice.rakuten.co.jp/",
		docsURL:    "https://webservice.rakuten.co.jp/documentation",
		summary:    "Rakuten OAuth 2.0 / OIDC for Japan e-commerce and ecosystem users.",
		summaryZH:  "日本乐天（Rakuten）OAuth 2.0 / OIDC 登录。",
	}),
	// 46. Foursquare
	buildSpec(presetBuilder{
		kind: PresetFoursquare, name: "Foursquare", category: "lifestyle", order: 460,
		ref: "endpoints.Foursquare", protocol: "oauth2",
		issuer: "https://foursquare.com", authURL: "https://foursquare.com/oauth2/authorize",
		tokenURL: "https://foursquare.com/oauth2/access_token", userInfoURL: "https://api.foursquare.com/v2/users/self?v=20260101",
		pkce: false, secretRequired: true,
		consoleURL: "https://foursquare.com/developers/apps",
		docsURL:    "https://docs.foursquare.com/developer/reference/authentication",
		summary:    "Foursquare OAuth 2.0 identity authentication.",
		summaryZH:  "Foursquare 地理位置社区 OAuth 2.0 登录。",
	}),
	// 47. OpenStreetMap
	buildSpec(presetBuilder{
		kind: PresetOpenStreetMap, name: "OpenStreetMap", category: "lifestyle", order: 470,
		ref: "endpoints.OpenStreetMap", protocol: "oauth2",
		issuer: "https://www.openstreetmap.org", authURL: "https://www.openstreetmap.org/oauth2/authorize",
		tokenURL: "https://www.openstreetmap.org/oauth2/token", userInfoURL: "https://api.openstreetmap.org/api/0.6/user/details.json",
		scopes: []string{"read_prefs"}, pkce: true, secretRequired: true,
		consoleURL: "https://www.openstreetmap.org/oauth2/applications",
		docsURL:    "https://wiki.openstreetmap.org/wiki/OAuth",
		summary:    "OpenStreetMap OAuth 2.0 with PKCE S256 support.",
		summaryZH:  "OpenStreetMap 开源地图社区 OAuth 2.0 登录（支持 PKCE S256）。",
	}),
	// 48. Asgardeo (WSO2)
	buildSpec(presetBuilder{
		kind: PresetAsgardeo, name: "Asgardeo (WSO2)", category: "enterprise", order: 480,
		ref: "endpoints.AsgardeoEndpoint", protocol: "oidc", requiresTenant: true,
		scopes: []string{"openid", "profile", "email"}, pkce: true, secretRequired: true,
		consoleURL: "https://console.asgardeo.io/",
		docsURL:    "https://wso2.com/asgardeo/docs/guides/authentication/oidc/discover-oidc-configs/",
		summary:    "WSO2 Asgardeo cloud CIAM OIDC provider parameterized by organization tenant.",
		summaryZH:  "WSO2 Asgardeo 云端 CIAM（OIDC），按组织租户名自动拼接端点。",
		extraFields: []ConfigFieldDescriptor{{
			Key: "tenant", Label: "Organization / Tenant", LabelZH: "组织租户名 (Tenant)", Type: "string", Required: true,
			Placeholder:   "my-org",
			Description:   "Asgardeo organization name used in https://api.asgardeo.io/t/<tenant>/oauth2/*.",
			DescriptionZH: "Asgardeo 组织名称，用于拼接 https://api.asgardeo.io/t/<tenant>/oauth2/* 端点。",
		}},
	}),
	// 49. Withings
	buildSpec(presetBuilder{
		kind: PresetWithings, name: "Withings", category: "lifestyle", order: 490,
		ref: "endpoints.Withings", protocol: "oauth2", scopeSep: ",", tokenUserOnly: true,
		issuer: "https://account.withings.com", authURL: "https://account.withings.com/oauth2_user/authorize2",
		tokenURL: "https://wbsapi.withings.net/v2/oauth2",
		scopes: []string{"user.info"}, pkce: false, secretRequired: true,
		consoleURL: "https://developer.withings.com/dashboard/",
		docsURL:    "https://developer.withings.com/developer-guide/v3/integration-guide/public-health-data-api/get-access/oauth-authorization-url/",
		summary:    "Withings Health OAuth 2.0 (successor to deprecated Nokia Health).",
		summaryZH:  "Withings 健康平台 OAuth 2.0（替代已废弃的 Nokia Health），直接从令牌响应提取 userid。",
		notes:      "Withings sends action=requesttoken during token exchange and returns userid inside the token body.",
		notesZH:    "Withings 令牌交换自动附带 action=requesttoken，并直接从响应体中提取 userid 作为外部主体标识。",
	}),
	// 50. Splitwise
	buildSpec(presetBuilder{
		kind: PresetSplitwise, name: "Splitwise", category: "lifestyle", order: 500,
		ref: "endpoints.Splitwise", protocol: "oauth2",
		issuer: "https://www.splitwise.com", authURL: "https://www.splitwise.com/oauth/authorize",
		tokenURL: "https://www.splitwise.com/oauth/token", userInfoURL: "https://secure.splitwise.com/api/v3.0/get_current_user",
		pkce: false, secretRequired: true,
		consoleURL: "https://secure.splitwise.com/apps",
		docsURL:    "https://dev.splitwise.com/",
		summary:    "Splitwise OAuth 2.0 authentication.",
		summaryZH:  "Splitwise OAuth 2.0 登录。",
	}),
	// 51. CERN
	buildSpec(presetBuilder{
		kind: PresetCERN, name: "CERN", category: "enterprise", order: 510,
		ref: "endpoints.Cern", protocol: "oidc",
		issuer: "https://auth.cern.ch/auth/realms/cern",
		authURL: "https://auth.cern.ch/auth/realms/cern/protocol/openid-connect/auth",
		tokenURL: "https://auth.cern.ch/auth/realms/cern/protocol/openid-connect/token",
		userInfoURL: "https://auth.cern.ch/auth/realms/cern/protocol/openid-connect/userinfo",
		scopes: []string{"openid", "profile", "email"}, pkce: true, secretRequired: true,
		consoleURL: "https://application-portal.web.cern.ch/",
		docsURL:    "https://auth.docs.cern.ch/applications/sso-registration/",
		summary:    "CERN Single Sign-On via Keycloak OpenID Connect.",
		summaryZH:  "CERN 科研机构统一身份认证（基于 Keycloak OIDC 端点）。",
		notes:      "Uses CERN's active Keycloak OIDC endpoints (auth.cern.ch), superseding legacy oauth.web.cern.ch URLs.",
		notesZH:    "已升级至 CERN 现行 Keycloak OIDC 端点（auth.cern.ch），替代已下线的旧版 oauth.web.cern.ch 地址。",
	}),
	// 52. Badgr (Canvas Badges)
	buildSpec(presetBuilder{
		kind: PresetBadgr, name: "Badgr (Canvas Badges)", category: "enterprise", order: 520,
		ref: "endpoints.Badgr", protocol: "oauth2",
		issuer: "https://badgr.com", authURL: "https://badgr.com/auth/oauth2/authorize",
		tokenURL: "https://api.badgr.io/o/token", userInfoURL: "https://api.badgr.io/v2/users/self",
		scopes: []string{"r:profile"}, pkce: false, secretRequired: true,
		consoleURL: "https://badgr.com/",
		docsURL:    "https://api.badgr.io/docs/v2/",
		summary:    "Badgr / Canvas Badges OAuth 2.0 identity provider.",
		summaryZH:  "Badgr / Canvas Badges 数字徽章平台 OAuth 2.0 登录。",
	}),
}

var genericProviderDescriptors = []PresetDescriptor{
	{
		Kind: PresetOIDC, DisplayName: "OpenID Connect (Generic OIDC)", Category: "generic", Order: 900,
		Protocol: "oidc", DefaultScopes: []string{"openid", "email", "profile"}, DefaultPKCE: true,
		TokenAuthMethod: TokenAuthPost, CallbackPathHint: "/auth/oauth/oidc/callback",
		Summary:   "Any standard OpenID Connect provider (Okta, Auth0, Keycloak, Authentik, Dex, ZITADEL, Authelia, etc.).",
		SummaryZH: "通用标准 OpenID Connect 身份源（适用于 Okta、Auth0、Keycloak、Authentik、Dex、ZITADEL 等）。",
		SetupSteps: []string{
			"Register a confidential OIDC Web client in your IdP and add the FastIAM callback URL.",
			"Supply Client ID, Client Secret, and the Issuer / Auth URL / Token URL / UserInfo URL (or discover via /.well-known/openid-configuration).",
		},
		SetupStepsZH: []string{
			"在企业 OIDC IdP 中注册 Web 客户端并将 FastIAM 回调地址加入白名单。",
			"填写 Client ID、Client Secret 以及 Auth URL、Token URL、UserInfo URL（可参考 /.well-known/openid-configuration）。",
		},
		Fields: []ConfigFieldDescriptor{
			{Key: "client_id", EnvKey: envVarKey(PresetOIDC, "client_id"), Label: "Client ID", LabelZH: "客户端 ID (Client ID)", Type: "string", Required: true, Placeholder: "oidc-client-id", Description: "OIDC client identifier.", DescriptionZH: "OIDC 客户端 ID。"},
			{Key: "client_secret", EnvKey: envVarKey(PresetOIDC, "client_secret"), Label: "Client Secret", LabelZH: "客户端密钥 (Client Secret)", Type: "secret", Required: false, Secret: true, Placeholder: "••••••••", Description: "OIDC client secret (optional for PKCE public clients).", DescriptionZH: "OIDC 客户端密钥（纯 PKCE 公开客户端可留空）。"},
			{Key: "issuer", EnvKey: envVarKey(PresetOIDC, "issuer"), Label: "Issuer URL", LabelZH: "签发者地址 (Issuer)", Type: "url", Required: false, Placeholder: "https://idp.example.com", Description: "OIDC Issuer URL.", DescriptionZH: "OIDC 签发者地址（Issuer）。"},
			{Key: "auth_url", EnvKey: envVarKey(PresetOIDC, "auth_url"), Label: "Authorization URL", LabelZH: "授权端点 (Auth URL)", Type: "url", Required: true, Placeholder: "https://idp.example.com/oauth2/authorize", Description: "Authorization endpoint URL.", DescriptionZH: "OAuth/OIDC 授权端点地址。"},
			{Key: "token_url", EnvKey: envVarKey(PresetOIDC, "token_url"), Label: "Token URL", LabelZH: "令牌端点 (Token URL)", Type: "url", Required: true, Placeholder: "https://idp.example.com/oauth2/token", Description: "Token exchange endpoint URL.", DescriptionZH: "Token 交换端点地址。"},
			{Key: "user_info_url", EnvKey: envVarKey(PresetOIDC, "user_info_url"), Label: "UserInfo URL", LabelZH: "用户信息端点 (UserInfo URL)", Type: "url", Required: true, Placeholder: "https://idp.example.com/oauth2/userinfo", Description: "UserInfo endpoint URL.", DescriptionZH: "UserInfo 用户信息端点地址。"},
			{Key: "jwks_url", EnvKey: envVarKey(PresetOIDC, "jwks_url"), Label: "JWKS URL", LabelZH: "公钥集地址 (JWKS URL)", Type: "url", Advanced: true, Placeholder: "https://idp.example.com/.well-known/jwks.json", Description: "Optional JWKS URL.", DescriptionZH: "可选：JWKS 公钥集地址。"},
			{Key: "scopes", EnvKey: envVarKey(PresetOIDC, "scopes"), Label: "Scopes", LabelZH: "授权范围 (Scopes)", Type: "string_list", Advanced: true, DefaultValue: "openid email profile", Placeholder: "openid email profile", Description: "OIDC scopes.", DescriptionZH: "OIDC 授权范围。"},
			{Key: "redirect_url", EnvKey: envVarKey(PresetOIDC, "redirect_url"), Label: "Redirect URL", LabelZH: "回调地址 (Redirect URL)", Type: "url", Advanced: true, Placeholder: "https://your-host.example.com/auth/oauth/oidc/callback", Description: "Optional explicit callback URL.", DescriptionZH: "可选：显式回调地址。"},
			{Key: "allowed_domains", EnvKey: envVarKey(PresetOIDC, "allowed_domains"), Label: "Allowed Email Domains", LabelZH: "允许的邮箱域名白名单", Type: "string_list", Advanced: true, Placeholder: "example.com", Description: "Optional verified email domain allowlist.", DescriptionZH: "可选：已验证邮箱域名白名单。"},
		},
	},
	{
		Kind: PresetCustom, DisplayName: "Custom OAuth 2.0", Category: "generic", Order: 910,
		Protocol: "oauth2", DefaultPKCE: true,
		TokenAuthMethod: TokenAuthPost, CallbackPathHint: "/auth/oauth/custom/callback",
		Summary:   "Custom RFC 6749 OAuth 2.0 authorization code provider with manually configured endpoints.",
		SummaryZH: "自定义标准 RFC 6749 OAuth 2.0 提供方，手动指定授权、令牌与用户信息端点。",
		Fields: []ConfigFieldDescriptor{
			{Key: "client_id", EnvKey: envVarKey(PresetCustom, "client_id"), Label: "Client ID", LabelZH: "客户端 ID (Client ID)", Type: "string", Required: true, Placeholder: "custom-client-id", Description: "OAuth 2.0 client identifier.", DescriptionZH: "OAuth 2.0 客户端 ID。"},
			{Key: "client_secret", EnvKey: envVarKey(PresetCustom, "client_secret"), Label: "Client Secret", LabelZH: "客户端密钥 (Client Secret)", Type: "secret", Required: false, Secret: true, Placeholder: "••••••••", Description: "OAuth 2.0 client secret.", DescriptionZH: "OAuth 2.0 客户端密钥。"},
			{Key: "auth_url", EnvKey: envVarKey(PresetCustom, "auth_url"), Label: "Authorization URL", LabelZH: "授权端点 (Auth URL)", Type: "url", Required: true, Placeholder: "https://auth.example.com/oauth/authorize", Description: "Authorization endpoint URL.", DescriptionZH: "授权端点地址。"},
			{Key: "token_url", EnvKey: envVarKey(PresetCustom, "token_url"), Label: "Token URL", LabelZH: "令牌端点 (Token URL)", Type: "url", Required: true, Placeholder: "https://auth.example.com/oauth/token", Description: "Token exchange endpoint URL.", DescriptionZH: "令牌交换端点地址。"},
			{Key: "user_info_url", EnvKey: envVarKey(PresetCustom, "user_info_url"), Label: "UserInfo URL", LabelZH: "用户信息端点 (UserInfo URL)", Type: "url", Required: true, Placeholder: "https://auth.example.com/oauth/userinfo", Description: "User profile JSON endpoint URL.", DescriptionZH: "用户信息 JSON 接口地址。"},
			{Key: "issuer", EnvKey: envVarKey(PresetCustom, "issuer"), Label: "Issuer", LabelZH: "签发者标识 (Issuer)", Type: "url", Advanced: true, Placeholder: "https://auth.example.com", Description: "Optional explicit issuer identifier.", DescriptionZH: "可选：显式签发者标识。"},
			{Key: "scopes", EnvKey: envVarKey(PresetCustom, "scopes"), Label: "Scopes", LabelZH: "授权范围 (Scopes)", Type: "string_list", Advanced: true, Placeholder: "profile email", Description: "Optional OAuth scopes.", DescriptionZH: "可选：OAuth Scope 列表。"},
			{Key: "redirect_url", EnvKey: envVarKey(PresetCustom, "redirect_url"), Label: "Redirect URL", LabelZH: "回调地址 (Redirect URL)", Type: "url", Advanced: true, Placeholder: "https://your-host.example.com/auth/oauth/custom/callback", Description: "Optional explicit callback URL.", DescriptionZH: "可选：显式回调地址。"},
			{Key: "allowed_domains", EnvKey: envVarKey(PresetCustom, "allowed_domains"), Label: "Allowed Email Domains", LabelZH: "允许的邮箱域名白名单", Type: "string_list", Advanced: true, Placeholder: "example.com", Description: "Optional verified email domain allowlist.", DescriptionZH: "可选：已验证邮箱域名白名单。"},
		},
	},
}

var (
	builtinPresetList      []string
	builtinPresetSpecByKey map[string]presetSpec
	genericDescByKey       map[string]PresetDescriptor
)

func init() {
	builtinPresetList = make([]string, 0, len(builtinPresetSpecs))
	builtinPresetSpecByKey = make(map[string]presetSpec, len(builtinPresetSpecs))
	for _, s := range builtinPresetSpecs {
		builtinPresetList = append(builtinPresetList, s.desc.Kind)
		builtinPresetSpecByKey[s.desc.Kind] = s
	}
	genericDescByKey = make(map[string]PresetDescriptor, len(genericProviderDescriptors))
	for _, d := range genericProviderDescriptors {
		genericDescByKey[d.Kind] = d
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

// CanonicalOrder returns the popularity-ranked display ordering key for a preset kind (999 for non-built-ins).
func CanonicalOrder(kind string) int {
	if spec, ok := builtinPresetSpecByKey[strings.ToLower(strings.TrimSpace(kind))]; ok {
		return spec.desc.Order
	}
	return 999
}

// PresetCatalog returns deep copies of all built-in OAuth2/OIDC preset descriptors sorted by popularity.
func PresetCatalog() []PresetDescriptor {
	out := make([]PresetDescriptor, 0, len(builtinPresetSpecs))
	for _, s := range builtinPresetSpecs {
		out = append(out, s.desc.Clone())
	}
	return out
}

// AllProviderDescriptors returns all built-in OAuth2/OIDC presets followed by generic OIDC and custom OAuth2 descriptors.
func AllProviderDescriptors() []PresetDescriptor {
	out := make([]PresetDescriptor, 0, len(builtinPresetSpecs)+len(genericProviderDescriptors))
	for _, s := range builtinPresetSpecs {
		out = append(out, s.desc.Clone())
	}
	for _, d := range genericProviderDescriptors {
		out = append(out, d.Clone())
	}
	return out
}

// LookupPresetDescriptor returns the descriptor for any built-in preset or generic ("oidc", "custom") kind.
func LookupPresetDescriptor(kind string) (PresetDescriptor, bool) {
	k := strings.ToLower(strings.TrimSpace(kind))
	if spec, ok := builtinPresetSpecByKey[k]; ok {
		return spec.desc.Clone(), true
	}
	if d, ok := genericDescByKey[k]; ok {
		return d.Clone(), true
	}
	return PresetDescriptor{}, false
}
