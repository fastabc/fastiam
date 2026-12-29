package catalog

import (
	"slices"
	"strings"

	"github.com/fastabc/fastiam/authkit/oauth2"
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

func EnvVarKey(kind, field string) string {
	k := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(kind), "-", "_"))
	f := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(field), "-", "_"))
	return "FASTIAM_OAUTH_" + k + "_" + f
}

func baseOAuthFields(kind string, secretRequired bool, extraPrimary []ConfigFieldDescriptor, defaultScopes []string, defaultAuth, defaultToken, defaultUserInfo, defaultJWKS, defaultIssuer string) []ConfigFieldDescriptor {
	fields := make([]ConfigFieldDescriptor, 0, len(extraPrimary)+11)
	fields = append(fields,
		ConfigFieldDescriptor{
			Key:           "client_id",
			EnvKey:        EnvVarKey(kind, "client_id"),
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
			EnvKey:        EnvVarKey(kind, "client_secret"),
			Label:         "Client Secret",
			LabelZH:       "客户端密钥 (Client Secret)",
			Type:          "secret",
			Required:      secretRequired,
			Secret:        true,
			Placeholder:   "••••••••",
			Description:   "OAuth 2.0 Client Secret issued by the provider.",
			DescriptionZH: "第三方平台分配的 OAuth 2.0 Client Secret。",
		},
	)
	for _, ef := range extraPrimary {
		if ef.EnvKey == "" {
			ef.EnvKey = EnvVarKey(kind, ef.Key)
		}
		fields = append(fields, ef)
	}
	fields = append(fields,
		ConfigFieldDescriptor{
			Key:           "scopes",
			EnvKey:        EnvVarKey(kind, "scopes"),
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
			Key:           "issuer",
			EnvKey:        EnvVarKey(kind, "issuer"),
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
			EnvKey:        EnvVarKey(kind, "auth_url"),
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
			EnvKey:        EnvVarKey(kind, "token_url"),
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
			EnvKey:        EnvVarKey(kind, "user_info_url"),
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
	if defaultJWKS != "" || kind == oauth2.PresetOIDC || kind == oauth2.PresetApple || kind == oauth2.PresetAzureADB2C {
		fields = append(fields, ConfigFieldDescriptor{
			Key:           "jwks_url",
			EnvKey:        EnvVarKey(kind, "jwks_url"),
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
}

func buildPreset(b presetBuilder) PresetDescriptor {
	if b.tokenAuth == "" {
		b.tokenAuth = oauth2.TokenAuthPost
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
	return desc
}

// builtinPresetSpecs is ordered strictly by global adoption and real-world OAuth login usage.

var genericProviderDescriptors = []PresetDescriptor{
	{
		Kind: oauth2.PresetOIDC, DisplayName: "OpenID Connect (Generic OIDC)", Category: "generic", Order: 900,
		Protocol: "oidc", DefaultScopes: []string{"openid", "email", "profile"}, DefaultPKCE: true,
		TokenAuthMethod: oauth2.TokenAuthPost, CallbackPathHint: "/auth/oauth/oidc/callback",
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
			{Key: "client_id", EnvKey: EnvVarKey(oauth2.PresetOIDC, "client_id"), Label: "Client ID", LabelZH: "客户端 ID (Client ID)", Type: "string", Required: true, Placeholder: "oidc-client-id", Description: "OIDC client identifier.", DescriptionZH: "OIDC 客户端 ID。"},
			{Key: "client_secret", EnvKey: EnvVarKey(oauth2.PresetOIDC, "client_secret"), Label: "Client Secret", LabelZH: "客户端密钥 (Client Secret)", Type: "secret", Required: false, Secret: true, Placeholder: "••••••••", Description: "OIDC client secret (optional for PKCE public clients).", DescriptionZH: "OIDC 客户端密钥（纯 PKCE 公开客户端可留空）。"},
			{Key: "issuer", EnvKey: EnvVarKey(oauth2.PresetOIDC, "issuer"), Label: "Issuer URL", LabelZH: "签发者地址 (Issuer)", Type: "url", Required: false, Placeholder: "https://idp.example.com", Description: "OIDC Issuer URL.", DescriptionZH: "OIDC 签发者地址（Issuer）。"},
			{Key: "auth_url", EnvKey: EnvVarKey(oauth2.PresetOIDC, "auth_url"), Label: "Authorization URL", LabelZH: "授权端点 (Auth URL)", Type: "url", Required: true, Placeholder: "https://idp.example.com/oauth2/authorize", Description: "Authorization endpoint URL.", DescriptionZH: "OAuth/OIDC 授权端点地址。"},
			{Key: "token_url", EnvKey: EnvVarKey(oauth2.PresetOIDC, "token_url"), Label: "Token URL", LabelZH: "令牌端点 (Token URL)", Type: "url", Required: true, Placeholder: "https://idp.example.com/oauth2/token", Description: "Token exchange endpoint URL.", DescriptionZH: "Token 交换端点地址。"},
			{Key: "user_info_url", EnvKey: EnvVarKey(oauth2.PresetOIDC, "user_info_url"), Label: "UserInfo URL", LabelZH: "用户信息端点 (UserInfo URL)", Type: "url", Required: true, Placeholder: "https://idp.example.com/oauth2/userinfo", Description: "UserInfo endpoint URL.", DescriptionZH: "UserInfo 用户信息端点地址。"},
			{Key: "jwks_url", EnvKey: EnvVarKey(oauth2.PresetOIDC, "jwks_url"), Label: "JWKS URL", LabelZH: "公钥集地址 (JWKS URL)", Type: "url", Advanced: true, Placeholder: "https://idp.example.com/.well-known/jwks.json", Description: "Optional JWKS URL.", DescriptionZH: "可选：JWKS 公钥集地址。"},
			{Key: "scopes", EnvKey: EnvVarKey(oauth2.PresetOIDC, "scopes"), Label: "Scopes", LabelZH: "授权范围 (Scopes)", Type: "string_list", Advanced: true, DefaultValue: "openid email profile", Placeholder: "openid email profile", Description: "OIDC scopes.", DescriptionZH: "OIDC 授权范围。"},
		},
	},
	{
		Kind: oauth2.PresetCustom, DisplayName: "Custom OAuth 2.0", Category: "generic", Order: 910,
		Protocol: "oauth2", DefaultPKCE: true,
		TokenAuthMethod: oauth2.TokenAuthPost, CallbackPathHint: "/auth/oauth/custom/callback",
		Summary:   "Custom RFC 6749 OAuth 2.0 authorization code provider with manually configured endpoints.",
		SummaryZH: "自定义标准 RFC 6749 OAuth 2.0 提供方，手动指定授权、令牌与用户信息端点。",
		Fields: []ConfigFieldDescriptor{
			{Key: "client_id", EnvKey: EnvVarKey(oauth2.PresetCustom, "client_id"), Label: "Client ID", LabelZH: "客户端 ID (Client ID)", Type: "string", Required: true, Placeholder: "custom-client-id", Description: "OAuth 2.0 client identifier.", DescriptionZH: "OAuth 2.0 客户端 ID。"},
			{Key: "client_secret", EnvKey: EnvVarKey(oauth2.PresetCustom, "client_secret"), Label: "Client Secret", LabelZH: "客户端密钥 (Client Secret)", Type: "secret", Required: false, Secret: true, Placeholder: "••••••••", Description: "OAuth 2.0 client secret.", DescriptionZH: "OAuth 2.0 客户端密钥。"},
			{Key: "auth_url", EnvKey: EnvVarKey(oauth2.PresetCustom, "auth_url"), Label: "Authorization URL", LabelZH: "授权端点 (Auth URL)", Type: "url", Required: true, Placeholder: "https://auth.example.com/oauth/authorize", Description: "Authorization endpoint URL.", DescriptionZH: "授权端点地址。"},
			{Key: "token_url", EnvKey: EnvVarKey(oauth2.PresetCustom, "token_url"), Label: "Token URL", LabelZH: "令牌端点 (Token URL)", Type: "url", Required: true, Placeholder: "https://auth.example.com/oauth/token", Description: "Token exchange endpoint URL.", DescriptionZH: "令牌交换端点地址。"},
			{Key: "user_info_url", EnvKey: EnvVarKey(oauth2.PresetCustom, "user_info_url"), Label: "UserInfo URL", LabelZH: "用户信息端点 (UserInfo URL)", Type: "url", Required: true, Placeholder: "https://auth.example.com/oauth/userinfo", Description: "User profile JSON endpoint URL.", DescriptionZH: "用户信息 JSON 接口地址。"},
			{Key: "issuer", EnvKey: EnvVarKey(oauth2.PresetCustom, "issuer"), Label: "Issuer", LabelZH: "签发者标识 (Issuer)", Type: "url", Advanced: true, Placeholder: "https://auth.example.com", Description: "Optional explicit issuer identifier.", DescriptionZH: "可选：显式签发者标识。"},
			{Key: "scopes", EnvKey: EnvVarKey(oauth2.PresetCustom, "scopes"), Label: "Scopes", LabelZH: "授权范围 (Scopes)", Type: "string_list", Advanced: true, Placeholder: "profile email", Description: "Optional OAuth scopes.", DescriptionZH: "可选：OAuth Scope 列表。"},
		},
	},
}

var (
	builtinPresetSpecs []PresetDescriptor
	builtinPresetByKey map[string]PresetDescriptor
	genericDescByKey   map[string]PresetDescriptor
)

func init() {
	builtinPresetSpecs = slices.Concat(globalPresets, regionalPresets, enterprisePresets)
	builtinPresetByKey = make(map[string]PresetDescriptor, len(builtinPresetSpecs))
	for _, d := range builtinPresetSpecs {
		builtinPresetByKey[d.Kind] = d
	}
	genericDescByKey = make(map[string]PresetDescriptor, len(genericProviderDescriptors))
	for _, d := range genericProviderDescriptors {
		genericDescByKey[d.Kind] = d
	}
}

// PresetCatalog returns deep copies of all built-in OAuth2/OIDC preset descriptors sorted by popularity.
func PresetCatalog() []PresetDescriptor {
	out := make([]PresetDescriptor, 0, len(builtinPresetSpecs))
	for _, d := range builtinPresetSpecs {
		out = append(out, d.Clone())
	}
	return out
}

// AllProviderDescriptors returns all built-in OAuth2/OIDC presets followed by generic OIDC and custom OAuth2 descriptors.
func AllProviderDescriptors() []PresetDescriptor {
	out := make([]PresetDescriptor, 0, len(builtinPresetSpecs)+len(genericProviderDescriptors))
	for _, d := range builtinPresetSpecs {
		out = append(out, d.Clone())
	}
	for _, d := range genericProviderDescriptors {
		out = append(out, d.Clone())
	}
	return out
}

// LookupPresetDescriptor returns the descriptor for any built-in preset or generic ("oidc", "custom") kind.
func LookupPresetDescriptor(kind string) (PresetDescriptor, bool) {
	k := strings.ToLower(strings.TrimSpace(kind))
	if d, ok := builtinPresetByKey[k]; ok {
		return d.Clone(), true
	}
	if d, ok := genericDescByKey[k]; ok {
		return d.Clone(), true
	}
	return PresetDescriptor{}, false
}
