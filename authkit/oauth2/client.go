package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fastabc/fastkit/errx"
	"github.com/fastabc/fastkit/jsonx"
)

const userAgent = "FastIAM-AuthKit-OAuth2"

var (
	// ErrTokenExchangeFailed indicates the provider token endpoint rejected or omitted tokens.
	ErrTokenExchangeFailed = errors.New("oauth2: token exchange failed")
	// ErrUserInfoFailed indicates fetching or validating user profile claims failed.
	ErrUserInfoFailed = errors.New("oauth2: userinfo fetch failed")

	reservedAuthParams = map[string]struct{}{
		"client_id":             {},
		"appid":                 {},
		"redirect_uri":          {},
		"response_type":         {},
		"state":                 {},
		"nonce":                 {},
		"code_challenge":        {},
		"code_challenge_method": {},
	}
)

// AuthURLParams carries per-authorization-request parameters for BuildAuthURL.
type AuthURLParams struct {
	RedirectURI   string
	State         string
	Nonce         string
	CodeChallenge string
	Scopes        []string          // Optional per-request scope override
	ExtraParams   map[string]string // Optional non-reserved query parameters (e.g. prompt, hd)
}

// ExchangeParams carries callback parameters for ExchangeCode.
type ExchangeParams struct {
	Code         string
	RedirectURI  string
	CodeVerifier string
}

// FetchProfileOptions carries optional verification and profile hints for FetchUserInfo.
type FetchProfileOptions struct {
	Nonce         string // Expected OIDC/Apple id_token nonce
	AppleUserJSON string // Apple form_post `user` JSON payload (sent on first sign-in)
}

// TokenResponse is the normalized OAuth2/OIDC token endpoint response.
type TokenResponse struct {
	AccessToken  string         `json:"access_token,omitempty"`
	TokenType    string         `json:"token_type,omitempty"`
	RefreshToken string         `json:"refresh_token,omitempty"`
	ExpiresIn    int64          `json:"expires_in,omitempty"`
	Scope        string         `json:"scope,omitempty"`
	IDToken      string         `json:"id_token,omitempty"`
	OpenID       string         `json:"openid,omitempty"`
	UnionID      string         `json:"unionid,omitempty"`
	Raw          map[string]any `json:"raw,omitempty"`
}

// ExternalProfile is the normalized external identity returned by FetchUserInfo.
type ExternalProfile struct {
	Issuer        string         `json:"issuer"`
	Subject       string         `json:"subject"`
	Email         string         `json:"email"`
	EmailVerified bool           `json:"email_verified"`
	DisplayName   string         `json:"display_name"`
	AvatarURL     string         `json:"avatar_url,omitempty"`
	RawClaims     map[string]any `json:"raw_claims,omitempty"`
}

// Client executes stateless OAuth2/OIDC Relying Party protocol operations.
type Client struct {
	httpClient      *http.Client
	timeout         time.Duration
	allowPrivateIPs bool
	now             func() time.Time
}

// ClientOption configures a Client.
type ClientOption func(*Client)

// WithHTTPClient sets a custom outbound *http.Client (redirects remain blocked on every request).
func WithHTTPClient(c *http.Client) ClientOption {
	return func(cl *Client) {
		if c != nil {
			cl.httpClient = c
		}
	}
}

// WithTimeout overrides the default outbound HTTP timeout when no custom client is provided.
func WithTimeout(d time.Duration) ClientOption {
	return func(cl *Client) {
		if d > 0 {
			cl.timeout = d
		}
	}
}

// WithAllowPrivateIPs allows explicitly configured private RFC1918/ULA endpoints for internal corporate IdPs.
func WithAllowPrivateIPs(allow bool) ClientOption {
	return func(cl *Client) {
		cl.allowPrivateIPs = allow
	}
}

// WithNow overrides the clock used for JWT expiry/nbf verification (primarily for deterministic testing).
func WithNow(fn func() time.Time) ClientOption {
	return func(cl *Client) {
		if fn != nil {
			cl.now = fn
		}
	}
}

// NewClient constructs a hardened OAuth2/OIDC Relying Party client.
func NewClient(opts ...ClientOption) *Client {
	cl := &Client{
		timeout: defaultHTTPTimeout,
		now:     time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(cl)
		}
	}
	if cl.httpClient == nil {
		cl.httpClient = NewSafeHTTPClient(cl.timeout, cl.allowPrivateIPs)
	}
	return cl
}

// BuildAuthURL constructs the provider authorization redirect URL with CSRF state, optional PKCE S256, and nonce.
func (c *Client) BuildAuthURL(p *Provider, params AuthURLParams) (string, error) {
	if p == nil {
		return "", ErrInvalidProviderConfig
	}
	state := strings.TrimSpace(params.State)
	if state == "" {
		return "", errors.New("oauth2: state is required")
	}
	redirectURI := strings.TrimSpace(params.RedirectURI)
	if err := ValidateEndpointURLWithOptions(redirectURI, c.allowPrivateIPs); err != nil {
		return "", fmt.Errorf("oauth2: invalid redirect_uri: %w", err)
	}
	u, err := url.Parse(p.authURL)
	if err != nil {
		return "", errx.SafeError(ErrInvalidEndpointURL.Error(), errors.Join(ErrInvalidEndpointURL, err))
	}

	scopes := p.scopes
	if len(params.Scopes) > 0 {
		scopes = params.Scopes
	}

	q := u.Query()
	for k, v := range params.ExtraParams {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" {
			continue
		}
		if _, reserved := reservedAuthParams[lk]; reserved {
			continue
		}
		q.Set(k, v)
	}

	if p.kind == PresetWeChat {
		q.Set("appid", p.clientID)
		q.Set("redirect_uri", redirectURI)
		q.Set("response_type", "code")
		if len(scopes) > 0 {
			q.Set("scope", strings.Join(scopes, ","))
		}
		q.Set("state", state)
		u.RawQuery = q.Encode()
		u.Fragment = "wechat_redirect"
		return u.String(), nil
	}

	q.Set("client_id", p.clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("state", state)
	if len(scopes) > 0 {
		sep := " "
		if p.kind == PresetFacebook {
			sep = ","
		}
		q.Set("scope", strings.Join(scopes, sep))
	}
	if p.kind == PresetApple {
		q.Set("response_mode", "form_post")
	}
	if nonce := strings.TrimSpace(params.Nonce); nonce != "" {
		q.Set("nonce", nonce)
	}
	if p.pkce && strings.TrimSpace(params.CodeChallenge) != "" {
		q.Set("code_challenge", strings.TrimSpace(params.CodeChallenge))
		q.Set("code_challenge_method", PKCEChallengeMethodS256)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ExchangeCode exchanges an authorization code at the provider's token endpoint with PKCE verifier support.
func (c *Client) ExchangeCode(ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	if p == nil {
		return TokenResponse{}, ErrInvalidProviderConfig
	}
	code := strings.TrimSpace(params.Code)
	if code == "" {
		return TokenResponse{}, fmt.Errorf("%w: authorization code is required", ErrTokenExchangeFailed)
	}
	redirectURI := strings.TrimSpace(params.RedirectURI)
	if p.kind != PresetWeChat {
		if err := ValidateEndpointURLWithOptions(redirectURI, c.allowPrivateIPs); err != nil {
			return TokenResponse{}, fmt.Errorf("oauth2: invalid redirect_uri: %w", err)
		}
	}

	switch p.kind {
	case PresetWeChat:
		return c.exchangeWeChat(ctx, p, code)
	case PresetQQ:
		return c.exchangeQQ(ctx, p, code, redirectURI)
	case PresetApple:
		return c.exchangeApple(ctx, p, code, redirectURI, strings.TrimSpace(params.CodeVerifier))
	default:
		return c.exchangeStandard(ctx, p, code, redirectURI, strings.TrimSpace(params.CodeVerifier))
	}
}

// FetchUserInfo retrieves and normalizes the external identity profile for token.
func (c *Client) FetchUserInfo(ctx context.Context, p *Provider, token TokenResponse, opts FetchProfileOptions) (ExternalProfile, error) {
	if p == nil {
		return ExternalProfile{}, ErrInvalidProviderConfig
	}

	var (
		profile ExternalProfile
		err     error
	)
	switch p.kind {
	case PresetApple:
		profile, err = c.fetchAppleProfile(ctx, p, token, opts)
	case PresetWeChat:
		profile, err = c.fetchWeChatProfile(ctx, p, token)
	case PresetQQ:
		profile, err = c.fetchQQProfile(ctx, p, token)
	default:
		profile, err = c.fetchStandardProfile(ctx, p, token)
	}
	if err != nil {
		return ExternalProfile{}, err
	}

	profile.Subject = strings.TrimSpace(profile.Subject)
	profile.Email = strings.ToLower(strings.TrimSpace(profile.Email))
	profile.DisplayName = strings.TrimSpace(profile.DisplayName)
	profile.AvatarURL = strings.TrimSpace(profile.AvatarURL)
	if profile.Issuer == "" {
		profile.Issuer = p.issuer
	}
	if profile.Subject == "" || len(profile.Subject) > 255 {
		return ExternalProfile{}, fmt.Errorf("%w: missing or oversized subject", ErrUserInfoFailed)
	}
	if len(profile.Email) > 255 {
		return ExternalProfile{}, fmt.Errorf("%w: oversized email", ErrUserInfoFailed)
	}
	return profile, nil
}

// ExchangeAndFetchUserInfo combines ExchangeCode and FetchUserInfo in one call.
func (c *Client) ExchangeAndFetchUserInfo(
	ctx context.Context,
	p *Provider,
	params ExchangeParams,
	opts FetchProfileOptions,
) (ExternalProfile, TokenResponse, error) {
	tok, err := c.ExchangeCode(ctx, p, params)
	if err != nil {
		return ExternalProfile{}, TokenResponse{}, err
	}
	profile, err := c.FetchUserInfo(ctx, p, tok, opts)
	if err != nil {
		return ExternalProfile{}, TokenResponse{}, err
	}
	return profile, tok, nil
}

func (c *Client) exchangeStandard(ctx context.Context, p *Provider, code, redirectURI, verifier string) (TokenResponse, error) {
	form := url.Values{}
	form.Set("client_id", p.clientID)
	if p.clientSecret != "" {
		form.Set("client_secret", p.clientSecret)
	}
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("grant_type", "authorization_code")
	if p.pkce && verifier != "" {
		form.Set("code_verifier", verifier)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, p.id, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return TokenResponse{}, safeHTTPStageError(ErrTokenExchangeFailed, p.id, status, err)
	}

	var parsed struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
		IDToken      string `json:"id_token"`
		Error        string `json:"error"`
	}
	rawObj, decErr := decodeJSONObject(body)
	if decErr == nil {
		decErr = decodeJSONStrict(body, &parsed)
	}
	if decErr != nil {
		if !errors.Is(decErr, jsonx.ErrInvalidJSON) {
			return TokenResponse{}, fmt.Errorf("%w: %s invalid token response: %w", ErrTokenExchangeFailed, p.id, decErr)
		}
		// Fallback for URL-encoded token responses (e.g., legacy GitHub form response).
		vals, err2 := url.ParseQuery(string(body))
		if err2 != nil {
			return TokenResponse{}, fmt.Errorf("%w: %s invalid token response", ErrTokenExchangeFailed, p.id)
		}
		parsed.AccessToken = vals.Get("access_token")
		parsed.TokenType = vals.Get("token_type")
		parsed.Scope = vals.Get("scope")
		parsed.IDToken = vals.Get("id_token")
		parsed.Error = vals.Get("error")
		rawObj = make(map[string]any, len(vals))
		for k, v := range vals {
			if len(v) > 0 {
				rawObj[k] = v[0]
			}
		}
	}
	if parsed.Error != "" {
		return TokenResponse{}, fmt.Errorf("%w: %s token endpoint rejected", ErrTokenExchangeFailed, p.id)
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return TokenResponse{}, fmt.Errorf("%w: %s token missing", ErrTokenExchangeFailed, p.id)
	}
	return TokenResponse{
		AccessToken:  parsed.AccessToken,
		TokenType:    parsed.TokenType,
		RefreshToken: parsed.RefreshToken,
		ExpiresIn:    parsed.ExpiresIn,
		Scope:        parsed.Scope,
		IDToken:      parsed.IDToken,
		Raw:          rawObj,
	}, nil
}

func (c *Client) exchangeApple(ctx context.Context, p *Provider, code, redirectURI, verifier string) (TokenResponse, error) {
	form := url.Values{}
	form.Set("client_id", p.clientID)
	if p.clientSecret != "" {
		form.Set("client_secret", p.clientSecret)
	}
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("grant_type", "authorization_code")
	if p.pkce && verifier != "" {
		form.Set("code_verifier", verifier)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, "apple", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return TokenResponse{}, safeHTTPStageError(ErrTokenExchangeFailed, "apple", status, err)
	}

	var parsed struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		IDToken      string `json:"id_token"`
		Error        string `json:"error"`
	}
	if err := decodeJSONStrict(body, &parsed); err != nil {
		return TokenResponse{}, fmt.Errorf("%w: apple invalid token response: %w", ErrTokenExchangeFailed, err)
	}
	if parsed.Error != "" {
		return TokenResponse{}, fmt.Errorf("%w: apple token endpoint rejected", ErrTokenExchangeFailed)
	}
	if strings.TrimSpace(parsed.IDToken) == "" {
		return TokenResponse{}, fmt.Errorf("%w: apple id_token missing", ErrTokenExchangeFailed)
	}
	rawObj, _ := decodeJSONObject(body)
	return TokenResponse{
		AccessToken:  parsed.AccessToken,
		TokenType:    parsed.TokenType,
		RefreshToken: parsed.RefreshToken,
		ExpiresIn:    parsed.ExpiresIn,
		IDToken:      parsed.IDToken,
		Raw:          rawObj,
	}, nil
}

func (c *Client) exchangeWeChat(ctx context.Context, p *Provider, code string) (TokenResponse, error) {
	u, err := url.Parse(p.tokenURL)
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, "wechat", err)
	}
	q := u.Query()
	q.Set("appid", p.clientID)
	q.Set("secret", p.clientSecret)
	q.Set("code", code)
	q.Set("grant_type", "authorization_code")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, "wechat", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return TokenResponse{}, safeHTTPStageError(ErrTokenExchangeFailed, "wechat", status, err)
	}
	var parsed struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
		OpenID       string `json:"openid"`
		UnionID      string `json:"unionid"`
		ErrCode      int    `json:"errcode"`
		ErrMsg       string `json:"errmsg"`
	}
	if err := decodeJSONStrict(body, &parsed); err != nil {
		return TokenResponse{}, fmt.Errorf("%w: wechat invalid token response: %w", ErrTokenExchangeFailed, err)
	}
	if parsed.ErrCode != 0 || strings.TrimSpace(parsed.AccessToken) == "" {
		return TokenResponse{}, fmt.Errorf("%w: wechat error %d", ErrTokenExchangeFailed, parsed.ErrCode)
	}
	rawObj, _ := decodeJSONObject(body)
	return TokenResponse{
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
		ExpiresIn:    parsed.ExpiresIn,
		Scope:        parsed.Scope,
		OpenID:       parsed.OpenID,
		UnionID:      parsed.UnionID,
		Raw:          rawObj,
	}, nil
}

func (c *Client) exchangeQQ(ctx context.Context, p *Provider, code, redirectURI string) (TokenResponse, error) {
	u, err := url.Parse(p.tokenURL)
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, "qq", err)
	}
	q := u.Query()
	q.Set("grant_type", "authorization_code")
	q.Set("client_id", p.clientID)
	q.Set("client_secret", p.clientSecret)
	q.Set("code", code)
	q.Set("redirect_uri", redirectURI)
	q.Set("fmt", "json")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, "qq", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return TokenResponse{}, safeHTTPStageError(ErrTokenExchangeFailed, "qq", status, err)
	}

	var parsed struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Error        int    `json:"error"`
		ErrorDesc    string `json:"error_description"`
	}
	rawObj, decErr := decodeJSONObject(body)
	if decErr == nil {
		decErr = decodeJSONStrict(body, &parsed)
	}
	if decErr != nil {
		if !errors.Is(decErr, jsonx.ErrInvalidJSON) {
			return TokenResponse{}, fmt.Errorf("%w: qq invalid token response: %w", ErrTokenExchangeFailed, decErr)
		}
		if vals, err2 := url.ParseQuery(string(body)); err2 == nil {
			if parsed.AccessToken == "" {
				parsed.AccessToken = vals.Get("access_token")
			}
			if rawObj == nil {
				rawObj = make(map[string]any, len(vals))
				for k, v := range vals {
					if len(v) > 0 {
						rawObj[k] = v[0]
					}
				}
			}
		}
	}
	if parsed.Error != 0 {
		return TokenResponse{}, fmt.Errorf("%w: qq error %d", ErrTokenExchangeFailed, parsed.Error)
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return TokenResponse{}, fmt.Errorf("%w: qq access_token missing", ErrTokenExchangeFailed)
	}
	return TokenResponse{
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
		ExpiresIn:    parsed.ExpiresIn,
		Raw:          rawObj,
	}, nil
}

func (c *Client) fetchStandardProfile(ctx context.Context, p *Provider, token TokenResponse) (ExternalProfile, error) {
	if strings.TrimSpace(token.AccessToken) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: access_token is required", ErrUserInfoFailed)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.userInfoURL, nil)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, p.id, err)
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return ExternalProfile{}, safeHTTPStageError(ErrUserInfoFailed, p.id, status, err)
	}
	raw, err := decodeJSONObject(body)
	if err != nil {
		return ExternalProfile{}, fmt.Errorf("%w: invalid JSON userinfo: %w", ErrUserInfoFailed, err)
	}

	profile := ExternalProfile{
		Issuer:        p.issuer,
		EmailVerified: claimBool(raw["email_verified"]),
		RawClaims:     raw,
	}

	switch p.kind {
	case PresetGitHub:
		profile.Subject = fmtAnyID(raw["id"])
		profile.DisplayName = firstString(raw, "name", "login")
		profile.Email = firstString(raw, "email")
		profile.AvatarURL = firstString(raw, "avatar_url")
		// Never trust GitHub's public /user email as verified; query /user/emails instead.
		profile.EmailVerified = false
		if email := c.fetchGitHubPrimaryEmail(ctx, p, token.AccessToken); email != "" {
			profile.Email = email
			profile.EmailVerified = true
		}
	case PresetGoogle:
		profile.Subject = firstString(raw, "sub", "id")
		profile.DisplayName = firstString(raw, "name", "given_name")
		profile.Email = firstString(raw, "email")
		profile.AvatarURL = firstString(raw, "picture")
	case PresetFacebook:
		profile.Subject = firstString(raw, "id")
		profile.DisplayName = firstString(raw, "name")
		profile.Email = firstString(raw, "email")
		if pic, ok := raw["picture"].(map[string]any); ok {
			if data, ok := pic["data"].(map[string]any); ok {
				profile.AvatarURL = firstString(data, "url")
			}
		}
	case PresetMicrosoft:
		profile.Subject = firstString(raw, "id", "sub")
		profile.DisplayName = firstString(raw, "displayName", "name")
		profile.Email = firstString(raw, "mail", "userPrincipalName", "email")
	default: // oidc / custom
		profile.Subject = firstString(raw, "sub", "id")
		if profile.Subject == "" {
			profile.Subject = fmtAnyID(raw["id"])
		}
		profile.DisplayName = firstString(raw, "name", "preferred_username", "nickname", "login")
		profile.Email = firstString(raw, "email")
		profile.AvatarURL = firstString(raw, "picture", "avatar_url")
	}

	return profile, nil
}

func (c *Client) fetchGitHubPrimaryEmail(ctx context.Context, p *Provider, accessToken string) string {
	endpoint := p.githubEmailsURL
	if endpoint == "" {
		endpoint = defaultGitHubEmailsURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, _, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return ""
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := jsonx.DecodeBytes(body, maxResponseBytes, &emails, jsonx.Options{
		RejectNull:    true,
		DuplicateKeys: jsonx.StructFold,
	}); err != nil {
		return ""
	}
	for _, e := range emails {
		if e.Primary && e.Verified && strings.TrimSpace(e.Email) != "" {
			return strings.TrimSpace(e.Email)
		}
	}
	for _, e := range emails {
		if e.Verified && strings.TrimSpace(e.Email) != "" {
			return strings.TrimSpace(e.Email)
		}
	}
	return ""
}

func (c *Client) fetchAppleProfile(ctx context.Context, p *Provider, token TokenResponse, opts FetchProfileOptions) (ExternalProfile, error) {
	if strings.TrimSpace(token.IDToken) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: apple id_token is required", ErrInvalidIDToken)
	}
	profile, err := VerifyAppleIDToken(
		ctx,
		c.httpClient,
		p.jwksURL,
		p.issuer,
		p.clientID,
		strings.TrimSpace(opts.Nonce),
		token.IDToken,
		c.now(),
		c.allowPrivateIPs,
	)
	if err != nil {
		return ExternalProfile{}, err
	}
	if strings.TrimSpace(opts.AppleUserJSON) != "" {
		if appleUser, err := ParseAppleUserJSON(opts.AppleUserJSON); err == nil {
			if name := appleUser.DisplayName(); name != "" {
				profile.DisplayName = name
			}
		}
	}
	return profile, nil
}

func (c *Client) fetchWeChatProfile(ctx context.Context, p *Provider, token TokenResponse) (ExternalProfile, error) {
	if strings.TrimSpace(token.AccessToken) == "" || strings.TrimSpace(token.OpenID) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: wechat access_token and openid are required", ErrUserInfoFailed)
	}
	u, err := url.Parse(p.userInfoURL)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, "wechat", err)
	}
	q := u.Query()
	q.Set("access_token", token.AccessToken)
	q.Set("openid", token.OpenID)
	q.Set("lang", "zh_CN")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, "wechat", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return ExternalProfile{}, safeHTTPStageError(ErrUserInfoFailed, "wechat", status, err)
	}
	var parsed struct {
		OpenID     string `json:"openid"`
		UnionID    string `json:"unionid"`
		Nickname   string `json:"nickname"`
		HeadImgURL string `json:"headimgurl"`
		ErrCode    int    `json:"errcode"`
		ErrMsg     string `json:"errmsg"`
	}
	if err := decodeJSONStrict(body, &parsed); err != nil {
		return ExternalProfile{}, fmt.Errorf("%w: wechat invalid userinfo response: %w", ErrUserInfoFailed, err)
	}
	if parsed.ErrCode != 0 {
		return ExternalProfile{}, fmt.Errorf("%w: wechat userinfo error %d", ErrUserInfoFailed, parsed.ErrCode)
	}
	raw, _ := decodeJSONObject(body)
	subject := parsed.UnionID
	if subject == "" {
		subject = token.UnionID
	}
	if subject == "" {
		subject = parsed.OpenID
	}
	if subject == "" {
		subject = token.OpenID
	}
	return ExternalProfile{
		Issuer:      p.issuer,
		Subject:     subject,
		DisplayName: parsed.Nickname,
		AvatarURL:   parsed.HeadImgURL,
		RawClaims:   raw,
	}, nil
}

func (c *Client) fetchQQProfile(ctx context.Context, p *Provider, token TokenResponse) (ExternalProfile, error) {
	if strings.TrimSpace(token.AccessToken) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: qq access_token is required", ErrUserInfoFailed)
	}
	openIDEndpoint := p.qqOpenIDURL
	if openIDEndpoint == "" {
		openIDEndpoint = defaultQQOpenIDURL
	}
	meURL, err := url.Parse(openIDEndpoint)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, "qq openid", err)
	}
	mq := meURL.Query()
	mq.Set("fmt", "json")
	mq.Set("access_token", token.AccessToken)
	meURL.RawQuery = mq.Encode()

	meReq, err := http.NewRequestWithContext(ctx, http.MethodGet, meURL.String(), nil)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, "qq openid", err)
	}
	meReq.Header.Set("User-Agent", userAgent)

	meBody, status, err := doHTTP(c.httpClient, meReq, c.allowPrivateIPs)
	if err != nil {
		return ExternalProfile{}, safeHTTPStageError(ErrUserInfoFailed, "qq openid", status, err)
	}
	cleanMe := stripJSONP(string(meBody))
	var me struct {
		OpenID string `json:"openid"`
	}
	if err := decodeJSONStrict([]byte(cleanMe), &me); err != nil || strings.TrimSpace(me.OpenID) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: qq openid missing", ErrUserInfoFailed)
	}

	uURL, err := url.Parse(p.userInfoURL)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, "qq userinfo", err)
	}
	uq := uURL.Query()
	uq.Set("access_token", token.AccessToken)
	uq.Set("oauth_consumer_key", p.clientID)
	uq.Set("openid", me.OpenID)
	uURL.RawQuery = uq.Encode()

	uReq, err := http.NewRequestWithContext(ctx, http.MethodGet, uURL.String(), nil)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, "qq userinfo", err)
	}
	uReq.Header.Set("Accept", "application/json")
	uReq.Header.Set("User-Agent", userAgent)

	uBody, uStatus, err := doHTTP(c.httpClient, uReq, c.allowPrivateIPs)
	if err != nil {
		return ExternalProfile{}, safeHTTPStageError(ErrUserInfoFailed, "qq userinfo", uStatus, err)
	}
	var parsed struct {
		Nickname     string `json:"nickname"`
		FigureURLQQ2 string `json:"figureurl_qq_2"`
		FigureURLQQ1 string `json:"figureurl_qq_1"`
	}
	if err := decodeJSONStrict(uBody, &parsed); err != nil {
		return ExternalProfile{}, fmt.Errorf("%w: invalid qq userinfo JSON: %w", ErrUserInfoFailed, err)
	}
	raw, _ := decodeJSONObject(uBody)
	if raw == nil {
		raw = make(map[string]any)
	}
	raw["openid"] = me.OpenID
	avatar := parsed.FigureURLQQ2
	if avatar == "" {
		avatar = parsed.FigureURLQQ1
	}
	return ExternalProfile{
		Issuer:      p.issuer,
		Subject:     me.OpenID,
		DisplayName: parsed.Nickname,
		AvatarURL:   avatar,
		RawClaims:   raw,
	}, nil
}

func decodeJSONObject(body []byte) (map[string]any, error) {
	if err := jsonx.DecodeBytes(body, maxResponseBytes, new(json.RawMessage), jsonx.Options{
		RequireObject: true,
		RejectNull:    true,
		DuplicateKeys: jsonx.Exact,
	}); err != nil {
		return nil, err
	}
	var raw map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("oauth2: expected JSON object")
	}
	return raw, nil
}

func stripJSONP(s string) string {
	trimmed := strings.TrimSpace(s)
	if idx := strings.Index(trimmed, "{"); idx >= 0 {
		if end := strings.LastIndex(trimmed, "}"); end > idx {
			return trimmed[idx : end+1]
		}
	}
	return trimmed
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func fmtAnyID(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case json.Number:
		return t.String()
	default:
		return ""
	}
}

func claimBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(strings.TrimSpace(t), "true")
	default:
		return false
	}
}
