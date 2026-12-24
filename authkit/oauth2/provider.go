package oauth2

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fastabc/fastkit/errx"
)

const (
	defaultAppleJWKSURL       = "https://appleid.apple.com/auth/keys"
	defaultGitHubEmailsURL    = "https://api.github.com/user/emails"
	defaultBitbucketEmailsURL = "https://api.bitbucket.org/2.0/user/emails"
	defaultQQOpenIDURL        = "https://graph.qq.com/oauth2.0/me"
)

var (
	// ErrInvalidProviderConfig indicates invalid or incomplete OAuth2/OIDC provider settings.
	ErrInvalidProviderConfig = errors.New("oauth2: invalid provider configuration")

	providerIDPattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	tenantPattern     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	hostPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
)

// ProviderConfig describes a built-in preset or generic OIDC/custom OAuth2 relying party provider.
type ProviderConfig struct {
	ID                 string   `json:"id"`
	Kind               string   `json:"kind,omitempty"` // Built-in preset kind, "oidc", or "custom" (defaults to ID)
	DisplayName        string   `json:"display_name,omitempty"`
	Icon               string   `json:"icon,omitempty"`
	ClientID           string   `json:"client_id"`
	ClientSecret       string   `json:"client_secret,omitempty"`
	Tenant             string   `json:"tenant,omitempty"`               // Microsoft Entra ID (default "common"), Azure AD B2C, Asgardeo
	Domain             string   `json:"domain,omitempty"`               // AWS Cognito domain URL or optional self-hosted GitLab base URL
	Policy             string   `json:"policy,omitempty"`               // Azure AD B2C user flow / policy name
	Host               string   `json:"host,omitempty"`                 // Shopify shop hostname (without scheme)
	APIKey             string   `json:"api_key,omitempty"`              // Stack Overflow Stack Apps key or Odnoklassniki application_key
	Issuer             string   `json:"issuer,omitempty"`               // Optional explicit issuer override
	AuthURL            string   `json:"auth_url,omitempty"`             // Authorization endpoint override / custom
	TokenURL           string   `json:"token_url,omitempty"`            // Token endpoint override / custom
	UserInfoURL        string   `json:"user_info_url,omitempty"`        // UserInfo endpoint override / custom
	JWKSURL            string   `json:"jwks_url,omitempty"`             // JWKS endpoint override (Apple / Azure AD B2C / OIDC)
	GitHubEmailsURL    string   `json:"github_emails_url,omitempty"`    // Optional GitHub /user/emails override
	BitbucketEmailsURL string   `json:"bitbucket_emails_url,omitempty"` // Optional Bitbucket /2.0/user/emails override
	QQOpenIDURL        string   `json:"qq_openid_url,omitempty"`        // Optional QQ /oauth2.0/me override
	Scopes             []string `json:"scopes,omitempty"`
	PKCE               *bool    `json:"pkce,omitempty"` // nil inherits preset default
}

// Provider is an immutable, validated OAuth2/OIDC provider specification.
type Provider struct {
	id                 string
	kind               string
	displayName        string
	icon               string
	clientID           string
	clientSecret       string
	tenant             string
	domain             string
	policy             string
	host               string
	apiKey             string
	issuer             string
	authURL            string
	tokenURL           string
	userInfoURL        string
	jwksURL            string
	githubEmailsURL    string
	bitbucketEmailsURL string
	qqOpenIDURL        string
	scopes             []string
	scopeSeparator     string
	tokenAuthMethod    string
	usesIDToken        bool
	tokenUserOnly      bool
	pkce               bool
}

// ProviderOption configures Provider validation and SSRF policy.
type ProviderOption func(*urlPolicyConfig)

// WithProviderAllowPrivateIPs permits private RFC1918/ULA IP addresses on provider endpoints.
func WithProviderAllowPrivateIPs(allow bool) ProviderOption {
	return func(c *urlPolicyConfig) { c.allowPrivateIPs = allow }
}

// WithProviderAllowLoopback permits loopback provider endpoints (for local development or testing).
func WithProviderAllowLoopback(allow bool) ProviderOption {
	return func(c *urlPolicyConfig) { c.allowLoopback = allow }
}

// NewProvider validates cfg with strict HTTPS and SSRF checks and resolves preset defaults.
func NewProvider(cfg ProviderConfig, opts ...ProviderOption) (*Provider, error) {
	var pol urlPolicyConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&pol)
		}
	}
	return newProviderWithPolicy(cfg, pol.allowPrivateIPs, pol.allowLoopback)
}

func newProviderWithPolicy(cfg ProviderConfig, allowPrivateIPs, allowLoopback bool) (*Provider, error) {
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
		id:              id,
		kind:            kind,
		icon:            kind,
		clientID:        clientID,
		clientSecret:    strings.TrimSpace(cfg.ClientSecret),
		tenant:          strings.TrimSpace(cfg.Tenant),
		domain:          strings.TrimRight(strings.TrimSpace(cfg.Domain), "/"),
		policy:          strings.TrimSpace(cfg.Policy),
		host:            strings.TrimSpace(cfg.Host),
		apiKey:          strings.TrimSpace(cfg.APIKey),
		scopeSeparator:  " ",
		tokenAuthMethod: TokenAuthPost,
	}

	explicitEndpoints := strings.TrimSpace(cfg.AuthURL) != "" && strings.TrimSpace(cfg.TokenURL) != ""

	if spec, ok := builtinPresetSpecByKey[kind]; ok {
		p.displayName = spec.displayName
		p.issuer = spec.issuer
		p.authURL = spec.authURL
		p.tokenURL = spec.tokenURL
		p.userInfoURL = spec.userInfoURL
		p.jwksURL = spec.jwksURL
		p.scopes = slices.Clone(spec.scopes)
		p.pkce = spec.pkce
		p.scopeSeparator = spec.scopeSeparator
		p.tokenAuthMethod = spec.tokenAuthMethod
		p.usesIDToken = spec.usesIDToken
		p.tokenUserOnly = spec.tokenUserOnly

		if err := applyPresetDerivedEndpoints(p, spec, explicitEndpoints, allowPrivateIPs, allowLoopback); err != nil {
			return nil, err
		}
		switch kind {
		case PresetGitHub:
			p.githubEmailsURL = defaultGitHubEmailsURL
		case PresetBitbucket:
			p.bitbucketEmailsURL = defaultBitbucketEmailsURL
		case PresetQQ:
			p.qqOpenIDURL = defaultQQOpenIDURL
		}
	} else if kind == PresetOIDC || kind == PresetCustom {
		p.displayName = id
		p.icon = "oauth"
		p.pkce = true
		if kind == PresetOIDC {
			p.scopes = []string{"openid", "email", "profile"}
		}
	} else {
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
	if v := strings.TrimSpace(cfg.BitbucketEmailsURL); v != "" {
		p.bitbucketEmailsURL = v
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
	if !p.usesIDToken && !p.tokenUserOnly && p.userInfoURL == "" {
		return nil, fmt.Errorf("%w: user_info_url is required for provider %q", ErrInvalidProviderConfig, id)
	}
	if p.usesIDToken && p.userInfoURL == "" && p.jwksURL == "" {
		return nil, fmt.Errorf("%w: jwks_url is required for %s provider %q", ErrInvalidProviderConfig, p.kind, id)
	}

	for _, endpoint := range []string{
		p.authURL,
		p.tokenURL,
		p.userInfoURL,
		p.jwksURL,
		p.githubEmailsURL,
		p.bitbucketEmailsURL,
		p.qqOpenIDURL,
	} {
		if endpoint != "" {
			if err := validateOutboundURL(endpoint, allowPrivateIPs, allowLoopback); err != nil {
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

func applyPresetDerivedEndpoints(p *Provider, spec presetSpec, explicitEndpoints, allowPrivateIPs, allowLoopback bool) error {
	switch p.kind {
	case PresetMicrosoft:
		tenant := p.tenant
		if tenant == "" {
			tenant = spec.defaultTenant
		}
		if !validIdentifierSegment(tenant) {
			return fmt.Errorf("%w: invalid microsoft tenant %q", ErrInvalidProviderConfig, tenant)
		}
		p.tenant = tenant
		p.issuer = fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", tenant)
		p.authURL = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/authorize", tenant)
		p.tokenURL = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", tenant)
	case PresetGitLab:
		if p.domain != "" {
			base, err := validateBaseDomain(p.domain, p.id, allowPrivateIPs, allowLoopback)
			if err != nil {
				return err
			}
			p.domain = base
			p.issuer = base
			p.authURL = base + "/oauth/authorize"
			p.tokenURL = base + "/oauth/token"
			p.userInfoURL = base + "/oauth/userinfo"
		}
	case PresetAWSCognito:
		if p.domain == "" {
			if !explicitEndpoints {
				return fmt.Errorf("%w: domain is required for aws_cognito provider %q", ErrInvalidProviderConfig, p.id)
			}
			return nil
		}
		base, err := validateBaseDomain(p.domain, p.id, allowPrivateIPs, allowLoopback)
		if err != nil {
			return err
		}
		p.domain = base
		p.issuer = base
		p.authURL = base + "/oauth2/authorize"
		p.tokenURL = base + "/oauth2/token"
		p.userInfoURL = base + "/oauth2/userInfo"
	case PresetAzureADB2C:
		if p.tenant == "" || p.policy == "" {
			if !explicitEndpoints {
				return fmt.Errorf("%w: tenant and policy are required for azure_ad_b2c provider %q", ErrInvalidProviderConfig, p.id)
			}
			return nil
		}
		if !validIdentifierSegment(p.tenant) {
			return fmt.Errorf("%w: invalid azure_ad_b2c tenant %q", ErrInvalidProviderConfig, p.tenant)
		}
		if !validIdentifierSegment(p.policy) {
			return fmt.Errorf("%w: invalid azure_ad_b2c policy %q", ErrInvalidProviderConfig, p.policy)
		}
		baseHost := fmt.Sprintf("https://%s.b2clogin.com/%s.onmicrosoft.com/%s", p.tenant, p.tenant, p.policy)
		p.issuer = baseHost + "/v2.0/"
		p.authURL = baseHost + "/oauth2/v2.0/authorize"
		p.tokenURL = baseHost + "/oauth2/v2.0/token"
		p.jwksURL = baseHost + "/discovery/v2.0/keys"
	case PresetAsgardeo:
		if p.tenant == "" {
			if !explicitEndpoints {
				return fmt.Errorf("%w: tenant is required for asgardeo provider %q", ErrInvalidProviderConfig, p.id)
			}
			return nil
		}
		if !validIdentifierSegment(p.tenant) {
			return fmt.Errorf("%w: invalid asgardeo tenant %q", ErrInvalidProviderConfig, p.tenant)
		}
		base := "https://api.asgardeo.io/t/" + p.tenant
		p.issuer = base + "/oauth2/token"
		p.authURL = base + "/oauth2/authorize"
		p.tokenURL = base + "/oauth2/token"
		p.userInfoURL = base + "/oauth2/userinfo"
	case PresetShopify:
		if p.host == "" {
			if !explicitEndpoints {
				return fmt.Errorf("%w: host is required for shopify provider %q", ErrInvalidProviderConfig, p.id)
			}
			return nil
		}
		if !validHostName(p.host) {
			return fmt.Errorf("%w: invalid shopify host %q", ErrInvalidProviderConfig, p.host)
		}
		base := "https://" + p.host
		p.issuer = base
		p.authURL = base + "/admin/oauth/authorize"
		p.tokenURL = base + "/admin/oauth/access_token"
		p.userInfoURL = base + "/admin/api/2025-10/shop.json"
	}
	return nil
}

func validIdentifierSegment(s string) bool {
	return tenantPattern.MatchString(s) && s != "." && !strings.Contains(s, "..")
}

func validHostName(s string) bool {
	return hostPattern.MatchString(s) && !strings.Contains(s, "..") && !strings.HasSuffix(s, ".")
}

func validateBaseDomain(raw, id string, allowPrivateIPs, allowLoopback bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if err := validateOutboundURL(trimmed, allowPrivateIPs, allowLoopback); err != nil {
		return "", errx.SafeError(
			fmt.Sprintf("%s (%s): %s", ErrInvalidProviderConfig.Error(), id, err.Error()),
			errors.Join(ErrInvalidProviderConfig, err),
		)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("%w: invalid domain %q for provider %q", ErrInvalidProviderConfig, raw, id)
	}
	return trimmed, nil
}

func (p *Provider) ID() string              { return p.id }
func (p *Provider) Kind() string            { return p.kind }
func (p *Provider) DisplayName() string     { return p.displayName }
func (p *Provider) Icon() string            { return p.icon }
func (p *Provider) ClientID() string        { return p.clientID }
func (p *Provider) UsesPKCE() bool          { return p.pkce }
func (p *Provider) TokenAuthMethod() string { return p.tokenAuthMethod }
func (p *Provider) Issuer() string          { return p.issuer }
func (p *Provider) AuthURL() string         { return p.authURL }
func (p *Provider) TokenURL() string        { return p.tokenURL }
func (p *Provider) UserInfoURL() string     { return p.userInfoURL }
func (p *Provider) JWKSURL() string         { return p.jwksURL }
func (p *Provider) Scopes() []string        { return slices.Clone(p.scopes) }

// RegistrationFingerprint returns a deterministic SHA-256 fingerprint binding the provider's
// endpoints, issuer, auxiliary URLs, PKCE, token auth method, and client_id so callback state
// cannot be replayed across reconfigured providers.
func (p *Provider) RegistrationFingerprint() string {
	b, _ := json.Marshal([12]string{
		p.kind, p.issuer, p.authURL, p.tokenURL, p.userInfoURL, p.jwksURL, p.clientID,
		p.githubEmailsURL, p.bitbucketEmailsURL, p.qqOpenIDURL, strconv.FormatBool(p.pkce), p.tokenAuthMethod,
	})
	return fmt.Sprintf("provider:%x", sha256.Sum256(b))
}
