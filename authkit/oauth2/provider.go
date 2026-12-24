package oauth2

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/fastabc/fastkit/errx"
)

const (
	PresetGitHub    = "github"
	PresetGoogle    = "google"
	PresetApple     = "apple"
	PresetFacebook  = "facebook"
	PresetMicrosoft = "microsoft"
	PresetWeChat    = "wechat"
	PresetQQ        = "qq"
	PresetOIDC      = "oidc"
	PresetCustom    = "custom"

	defaultAppleJWKSURL    = "https://appleid.apple.com/auth/keys"
	defaultGitHubEmailsURL = "https://api.github.com/user/emails"
	defaultQQOpenIDURL     = "https://graph.qq.com/oauth2.0/me"
)

var (
	// ErrInvalidProviderConfig indicates invalid or incomplete OAuth2/OIDC provider settings.
	ErrInvalidProviderConfig = errors.New("oauth2: invalid provider configuration")

	providerIDPattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	msTenantPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

	builtinPresetList = []string{
		PresetGitHub,
		PresetGoogle,
		PresetApple,
		PresetFacebook,
		PresetMicrosoft,
		PresetWeChat,
		PresetQQ,
	}

	canonicalOrder = map[string]int{
		PresetGitHub:    10,
		PresetGoogle:    20,
		PresetApple:     30,
		PresetFacebook:  40,
		PresetMicrosoft: 50,
		PresetWeChat:    60,
		PresetQQ:        70,
	}
)

// ProviderConfig describes a built-in preset or generic OIDC/custom OAuth2 relying party provider.
type ProviderConfig struct {
	ID              string   `json:"id"`
	Kind            string   `json:"kind,omitempty"` // github|google|apple|facebook|microsoft|wechat|qq|oidc|custom (defaults to ID)
	DisplayName     string   `json:"display_name,omitempty"`
	Icon            string   `json:"icon,omitempty"`
	ClientID        string   `json:"client_id"`
	ClientSecret    string   `json:"client_secret,omitempty"`
	Tenant          string   `json:"tenant,omitempty"`            // Microsoft Entra ID tenant (default: "common")
	Issuer          string   `json:"issuer,omitempty"`            // Optional explicit issuer override
	AuthURL         string   `json:"auth_url,omitempty"`          // Authorization endpoint override / custom
	TokenURL        string   `json:"token_url,omitempty"`         // Token endpoint override / custom
	UserInfoURL     string   `json:"user_info_url,omitempty"`     // UserInfo endpoint override / custom
	JWKSURL         string   `json:"jwks_url,omitempty"`          // JWKS endpoint override (Apple / OIDC)
	GitHubEmailsURL string   `json:"github_emails_url,omitempty"` // Optional GitHub /user/emails override
	QQOpenIDURL     string   `json:"qq_openid_url,omitempty"`     // Optional QQ /oauth2.0/me override
	Scopes          []string `json:"scopes,omitempty"`
	PKCE            *bool    `json:"pkce,omitempty"` // nil inherits preset default
}

// Provider is an immutable, validated OAuth2/OIDC provider specification.
type Provider struct {
	id              string
	kind            string
	displayName     string
	icon            string
	clientID        string
	clientSecret    string
	tenant          string
	issuer          string
	authURL         string
	tokenURL        string
	userInfoURL     string
	jwksURL         string
	githubEmailsURL string
	qqOpenIDURL     string
	scopes          []string
	pkce            bool
}

// BuiltinPresets returns the canonical list of built-in OAuth2/OIDC provider preset names.
func BuiltinPresets() []string {
	return slices.Clone(builtinPresetList)
}

// IsBuiltinPreset reports whether kind is one of the 7 built-in presets.
func IsBuiltinPreset(kind string) bool {
	_, ok := canonicalOrder[strings.ToLower(strings.TrimSpace(kind))]
	return ok
}

// CanonicalOrder returns the UI display ordering key for a preset kind (999 for non-built-ins).
func CanonicalOrder(kind string) int {
	if ord, ok := canonicalOrder[strings.ToLower(strings.TrimSpace(kind))]; ok {
		return ord
	}
	return 999
}

// NewProvider validates cfg with strict HTTPS/loopback and SSRF checks and resolves preset defaults.
func NewProvider(cfg ProviderConfig) (*Provider, error) {
	return NewProviderWithOptions(cfg, false)
}

// NewProviderWithOptions validates cfg and resolves preset defaults, optionally allowing private IP literals.
func NewProviderWithOptions(cfg ProviderConfig, allowPrivateIPs bool) (*Provider, error) {
	id := strings.ToLower(strings.TrimSpace(cfg.ID))
	kind := strings.ToLower(strings.TrimSpace(cfg.Kind))
	if id == "" {
		id = kind
	}
	if !providerIDPattern.MatchString(id) {
		return nil, fmt.Errorf("%w: invalid provider ID %q", ErrInvalidProviderConfig, cfg.ID)
	}
	if kind == "" {
		if IsBuiltinPreset(id) || id == PresetOIDC {
			kind = id
		} else {
			kind = PresetCustom
		}
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		return nil, fmt.Errorf("%w: client_id is required for provider %q", ErrInvalidProviderConfig, id)
	}

	p := &Provider{
		id:           id,
		kind:         kind,
		icon:         kind,
		clientID:     clientID,
		clientSecret: strings.TrimSpace(cfg.ClientSecret),
	}

	switch kind {
	case PresetGitHub:
		p.displayName = "GitHub"
		p.issuer = "https://github.com"
		p.authURL = "https://github.com/login/oauth/authorize"
		p.tokenURL = "https://github.com/login/oauth/access_token"
		p.userInfoURL = "https://api.github.com/user"
		p.githubEmailsURL = defaultGitHubEmailsURL
		p.scopes = []string{"read:user", "user:email"}
		p.pkce = true
	case PresetGoogle:
		p.displayName = "Google"
		p.issuer = "https://accounts.google.com"
		p.authURL = "https://accounts.google.com/o/oauth2/v2/auth"
		p.tokenURL = "https://oauth2.googleapis.com/token"
		p.userInfoURL = "https://openidconnect.googleapis.com/v1/userinfo"
		p.scopes = []string{"openid", "email", "profile"}
		p.pkce = true
	case PresetApple:
		p.displayName = "Apple"
		p.issuer = "https://appleid.apple.com"
		p.authURL = "https://appleid.apple.com/auth/authorize"
		p.tokenURL = "https://appleid.apple.com/auth/token"
		p.jwksURL = defaultAppleJWKSURL
		p.scopes = []string{"name", "email"}
		p.pkce = false
	case PresetFacebook:
		p.displayName = "Facebook"
		p.issuer = "https://www.facebook.com"
		p.authURL = "https://www.facebook.com/v19.0/dialog/oauth"
		p.tokenURL = "https://graph.facebook.com/v19.0/oauth/access_token"
		p.userInfoURL = "https://graph.facebook.com/v19.0/me?fields=id,name,email,picture"
		p.scopes = []string{"email", "public_profile"}
		p.pkce = false
	case PresetMicrosoft:
		tenant := strings.TrimSpace(cfg.Tenant)
		if tenant == "" {
			tenant = "common"
		}
		if !msTenantPattern.MatchString(tenant) || strings.Contains(tenant, "..") {
			return nil, fmt.Errorf("%w: invalid microsoft tenant %q", ErrInvalidProviderConfig, tenant)
		}
		p.tenant = tenant
		p.displayName = "Microsoft"
		p.issuer = fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", tenant)
		p.authURL = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/authorize", tenant)
		p.tokenURL = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", tenant)
		p.userInfoURL = "https://graph.microsoft.com/v1.0/me"
		p.scopes = []string{"openid", "profile", "email", "User.Read"}
		p.pkce = true
	case PresetWeChat:
		p.displayName = "WeChat"
		p.issuer = "https://open.weixin.qq.com"
		p.authURL = "https://open.weixin.qq.com/connect/qrconnect"
		p.tokenURL = "https://api.weixin.qq.com/sns/oauth2/access_token"
		p.userInfoURL = "https://api.weixin.qq.com/sns/userinfo"
		p.scopes = []string{"snsapi_login"}
		p.pkce = false
	case PresetQQ:
		p.displayName = "QQ"
		p.issuer = "https://graph.qq.com"
		p.authURL = "https://graph.qq.com/oauth2.0/authorize"
		p.tokenURL = "https://graph.qq.com/oauth2.0/token"
		p.userInfoURL = "https://graph.qq.com/user/get_user_info"
		p.qqOpenIDURL = defaultQQOpenIDURL
		p.scopes = []string{"get_user_info"}
		p.pkce = false
	case PresetOIDC, PresetCustom:
		p.displayName = id
		p.icon = "oauth"
		p.pkce = true
		if kind == PresetOIDC {
			p.scopes = []string{"openid", "email", "profile"}
		}
	default:
		return nil, fmt.Errorf("%w: unsupported provider kind %q", ErrInvalidProviderConfig, kind)
	}

	if v := strings.TrimSpace(cfg.DisplayName); v != "" {
		p.displayName = v
	}
	if v := strings.TrimSpace(cfg.Icon); v != "" {
		p.icon = v
	}
	if v := strings.TrimSpace(cfg.Issuer); v != "" {
		p.issuer = v
	}
	if v := strings.TrimSpace(cfg.AuthURL); v != "" {
		p.authURL = v
	}
	if v := strings.TrimSpace(cfg.TokenURL); v != "" {
		p.tokenURL = v
	}
	if v := strings.TrimSpace(cfg.UserInfoURL); v != "" {
		p.userInfoURL = v
	}
	if v := strings.TrimSpace(cfg.JWKSURL); v != "" {
		p.jwksURL = v
	}
	if v := strings.TrimSpace(cfg.GitHubEmailsURL); v != "" {
		p.githubEmailsURL = v
	}
	if v := strings.TrimSpace(cfg.QQOpenIDURL); v != "" {
		p.qqOpenIDURL = v
	}
	if len(cfg.Scopes) > 0 {
		scopes := make([]string, 0, len(cfg.Scopes))
		for _, s := range cfg.Scopes {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				scopes = append(scopes, trimmed)
			}
		}
		if len(scopes) > 0 {
			p.scopes = scopes
		}
	}
	if cfg.PKCE != nil {
		p.pkce = *cfg.PKCE
	}

	if p.authURL == "" || p.tokenURL == "" {
		return nil, fmt.Errorf("%w: auth_url and token_url are required for provider %q", ErrInvalidProviderConfig, id)
	}
	if p.kind != PresetApple && p.userInfoURL == "" {
		return nil, fmt.Errorf("%w: user_info_url is required for provider %q", ErrInvalidProviderConfig, id)
	}
	if p.kind == PresetApple && p.jwksURL == "" {
		return nil, fmt.Errorf("%w: jwks_url is required for apple provider %q", ErrInvalidProviderConfig, id)
	}

	for _, endpoint := range []string{
		p.authURL,
		p.tokenURL,
		p.userInfoURL,
		p.jwksURL,
		p.githubEmailsURL,
		p.qqOpenIDURL,
	} {
		if endpoint != "" {
			if err := ValidateEndpointURLWithOptions(endpoint, allowPrivateIPs); err != nil {
				return nil, errx.SafeError(
					fmt.Sprintf("%s (%s): %s", ErrInvalidProviderConfig.Error(), id, err.Error()),
					errors.Join(ErrInvalidProviderConfig, err),
				)
			}
		}
	}

	if p.issuer == "" {
		if u, err := url.Parse(p.authURL); err == nil && u.Scheme != "" && u.Host != "" {
			p.issuer = u.Scheme + "://" + u.Host
		} else {
			p.issuer = "oauth:" + p.id
		}
	}

	return p, nil
}

func (p *Provider) ID() string          { return p.id }
func (p *Provider) Kind() string        { return p.kind }
func (p *Provider) DisplayName() string { return p.displayName }
func (p *Provider) Icon() string        { return p.icon }
func (p *Provider) ClientID() string    { return p.clientID }
func (p *Provider) UsesPKCE() bool      { return p.pkce }
func (p *Provider) Issuer() string      { return p.issuer }
func (p *Provider) AuthURL() string     { return p.authURL }
func (p *Provider) TokenURL() string    { return p.tokenURL }
func (p *Provider) UserInfoURL() string { return p.userInfoURL }
func (p *Provider) JWKSURL() string     { return p.jwksURL }
func (p *Provider) Scopes() []string    { return slices.Clone(p.scopes) }

// RegistrationFingerprint returns a deterministic SHA-256 fingerprint binding the provider's
// endpoints, issuer, and client_id so callback state cannot be replayed across reconfigured providers.
func (p *Provider) RegistrationFingerprint() string {
	b, _ := json.Marshal([6]string{p.kind, p.issuer, p.authURL, p.tokenURL, p.userInfoURL, p.clientID})
	return fmt.Sprintf("provider:%x", sha256.Sum256(b))
}
