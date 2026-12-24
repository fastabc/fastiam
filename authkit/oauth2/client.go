package oauth2

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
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
		sep := p.scopeSeparator
		if sep == "" {
			sep = " "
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
	case PresetWithings:
		return c.exchangeWithings(ctx, p, code, redirectURI)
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
	switch {
	case p.kind == PresetApple:
		profile, err = c.fetchAppleProfile(ctx, p, token, opts)
	case p.kind == PresetAzureADB2C && p.userInfoURL == "":
		profile, err = c.fetchIDTokenProfile(ctx, p, token, opts)
	case p.kind == PresetWeChat:
		profile, err = c.fetchWeChatProfile(ctx, p, token)
	case p.kind == PresetQQ:
		profile, err = c.fetchQQProfile(ctx, p, token)
	case p.kind == PresetWithings && p.userInfoURL == "":
		profile, err = c.fetchWithingsTokenProfile(p, token)
	case p.kind == PresetOdnoklassniki:
		profile, err = c.fetchOdnoklassnikiProfile(ctx, p, token)
	case p.kind == PresetShopify:
		profile, err = c.fetchShopifyProfile(ctx, p, token)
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
	useBasic := p.tokenAuthMethod == TokenAuthBasic && p.clientSecret != ""
	if !useBasic {
		form.Set("client_id", p.clientID)
		if p.clientSecret != "" {
			form.Set("client_secret", p.clientSecret)
		}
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
	if useBasic {
		req.SetBasicAuth(p.clientID, p.clientSecret)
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
		if !(p.usesIDToken && strings.TrimSpace(parsed.IDToken) != "") {
			return TokenResponse{}, fmt.Errorf("%w: %s token missing", ErrTokenExchangeFailed, p.id)
		}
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

func (c *Client) exchangeWithings(ctx context.Context, p *Provider, code, redirectURI string) (TokenResponse, error) {
	form := url.Values{}
	form.Set("action", "requesttoken")
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", p.clientID)
	if p.clientSecret != "" {
		form.Set("client_secret", p.clientSecret)
	}
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)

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
	rawObj, err := decodeJSONObject(body)
	if err != nil {
		return TokenResponse{}, fmt.Errorf("%w: withings invalid token response: %w", ErrTokenExchangeFailed, err)
	}
	if st, ok := rawObj["status"].(json.Number); ok {
		if v, err := st.Int64(); err == nil && v != 0 {
			return TokenResponse{}, fmt.Errorf("%w: withings status %d", ErrTokenExchangeFailed, v)
		}
	}
	src := rawObj
	if nested := nestedMap(rawObj, "body"); nested != nil {
		src = nested
	}
	accessToken := firstString(src, "access_token")
	if accessToken == "" {
		return TokenResponse{}, fmt.Errorf("%w: withings access_token missing", ErrTokenExchangeFailed)
	}
	return TokenResponse{
		AccessToken:  accessToken,
		TokenType:    firstString(src, "token_type"),
		RefreshToken: firstString(src, "refresh_token"),
		Scope:        firstString(src, "scope"),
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

	req, err := buildUserInfoRequest(ctx, p, token.AccessToken)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, p.id, err)
	}

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return ExternalProfile{}, safeHTTPStageError(ErrUserInfoFailed, p.id, status, err)
	}
	raw, err := decodeJSONObject(body)
	if err != nil {
		return ExternalProfile{}, fmt.Errorf("%w: invalid JSON userinfo: %w", ErrUserInfoFailed, err)
	}

	return c.extractStandardProfile(ctx, p, token, raw), nil
}

func buildUserInfoRequest(ctx context.Context, p *Provider, accessToken string) (*http.Request, error) {
	endpoint := p.userInfoURL
	method := http.MethodGet
	var reqBody *strings.Reader

	switch p.kind {
	case PresetDropbox:
		method = http.MethodPost
		reqBody = strings.NewReader("null")
	case PresetMailru:
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		q := u.Query()
		q.Set("access_token", accessToken)
		u.RawQuery = q.Encode()
		endpoint = u.String()
	case PresetFoursquare:
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		q := u.Query()
		q.Set("oauth_token", accessToken)
		if q.Get("v") == "" {
			q.Set("v", "20260101")
		}
		u.RawQuery = q.Encode()
		endpoint = u.String()
	case PresetStackOverflow:
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		q := u.Query()
		q.Set("access_token", accessToken)
		if q.Get("site") == "" {
			q.Set("site", "stackoverflow")
		}
		if p.apiKey != "" {
			q.Set("key", p.apiKey)
		}
		u.RawQuery = q.Encode()
		endpoint = u.String()
	}

	var req *http.Request
	var err error
	if reqBody != nil {
		req, err = http.NewRequestWithContext(ctx, method, endpoint, reqBody)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, endpoint, nil)
	}
	if err != nil {
		return nil, err
	}

	switch p.kind {
	case PresetYandex:
		req.Header.Set("Authorization", "OAuth "+accessToken)
	case PresetDropbox:
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Content-Type", "application/json")
	case PresetMailru, PresetFoursquare, PresetStackOverflow:
		// Access token is supplied via provider-specified query parameter.
	default:
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}

	if p.kind == PresetHeroku {
		req.Header.Set("Accept", "application/vnd.heroku+json; version=3")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	req.Header.Set("User-Agent", userAgent)
	return req, nil
}

func (c *Client) extractStandardProfile(ctx context.Context, p *Provider, token TokenResponse, raw map[string]any) ExternalProfile {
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
	case PresetGoogle, PresetLinkedIn, PresetGitLab, PresetYahoo, PresetTwitch, PresetAsgardeo, PresetRakuten, PresetCERN:
		profile.Subject = firstString(raw, "sub", "cern_upn")
		if profile.Subject == "" {
			profile.Subject = fmtAnyID(raw["id"])
		}
		profile.DisplayName = firstString(raw, "name", "preferred_username", "nickname", "given_name", "username")
		if profile.DisplayName == "" {
			profile.DisplayName = joinName(firstString(raw, "given_name"), firstString(raw, "family_name"))
		}
		profile.Email = firstString(raw, "email")
		profile.AvatarURL = firstString(raw, "picture", "avatar_url")
	case PresetFacebook:
		profile.Subject = firstString(raw, "id")
		profile.DisplayName = firstString(raw, "name")
		profile.Email = firstString(raw, "email")
		if pic := nestedMap(raw, "picture"); pic != nil {
			if data := nestedMap(pic, "data"); data != nil {
				profile.AvatarURL = firstString(data, "url")
			}
		}
	case PresetMicrosoft:
		profile.Subject = firstString(raw, "id", "sub")
		profile.DisplayName = firstString(raw, "displayName", "name")
		profile.Email = firstString(raw, "mail", "userPrincipalName", "email")
	case PresetX:
		data := nestedMap(raw, "data")
		if data == nil {
			data = raw
		}
		profile.Subject = fmtAnyID(data["id"])
		profile.DisplayName = firstString(data, "name", "username")
		profile.Email = firstString(data, "confirmed_email", "email")
		profile.EmailVerified = firstString(data, "confirmed_email") != ""
		profile.AvatarURL = firstString(data, "profile_image_url")
	case PresetDiscord:
		profile.Subject = fmtAnyID(raw["id"])
		profile.DisplayName = firstString(raw, "global_name", "username")
		profile.Email = firstString(raw, "email")
		profile.EmailVerified = claimBool(raw["verified"])
		if av := firstString(raw, "avatar"); av != "" {
			if strings.HasPrefix(av, "https://") || strings.HasPrefix(av, "http://") {
				profile.AvatarURL = av
			} else if profile.Subject != "" {
				profile.AvatarURL = fmt.Sprintf("https://cdn.discordapp.com/avatars/%s/%s.png", profile.Subject, av)
			}
		}
	case PresetSlack:
		profile.Subject = firstString(raw, "sub", "https://slack.com/user_id", "user_id")
		profile.DisplayName = firstString(raw, "name", "given_name")
		profile.Email = firstString(raw, "email")
		profile.AvatarURL = firstString(raw, "picture", "https://slack.com/user_image_192")
	case PresetAmazon:
		profile.Subject = firstString(raw, "user_id", "id")
		profile.DisplayName = firstString(raw, "name")
		profile.Email = firstString(raw, "email")
		profile.EmailVerified = false
	case PresetAWSCognito:
		profile.Subject = firstString(raw, "sub", "username")
		profile.DisplayName = firstString(raw, "name", "preferred_username", "username")
		profile.Email = firstString(raw, "email")
		profile.AvatarURL = firstString(raw, "picture")
	case PresetLine:
		profile.Subject = firstString(raw, "userId", "sub")
		profile.DisplayName = firstString(raw, "displayName", "name")
		profile.Email = firstString(raw, "email")
		profile.AvatarURL = firstString(raw, "pictureUrl", "picture")
	case PresetKakao:
		profile.Subject = fmtAnyID(raw["id"])
		acc := nestedMap(raw, "kakao_account")
		props := nestedMap(raw, "properties")
		if acc != nil {
			if prof := nestedMap(acc, "profile"); prof != nil {
				profile.DisplayName = firstString(prof, "nickname")
				profile.AvatarURL = firstString(prof, "profile_image_url", "thumbnail_image_url")
			}
			profile.Email = firstString(acc, "email")
			profile.EmailVerified = claimBool(acc["is_email_verified"]) && claimBool(acc["is_email_valid"])
		}
		if profile.DisplayName == "" && props != nil {
			profile.DisplayName = firstString(props, "nickname")
		}
		if profile.AvatarURL == "" && props != nil {
			profile.AvatarURL = firstString(props, "profile_image")
		}
	case PresetNaver:
		resp := nestedMap(raw, "response")
		if resp == nil {
			resp = raw
		}
		profile.Subject = firstString(resp, "id")
		profile.DisplayName = firstString(resp, "name", "nickname")
		profile.Email = firstString(resp, "email")
		profile.EmailVerified = false
		profile.AvatarURL = firstString(resp, "profile_image")
	case PresetPayPal:
		profile.Subject = firstString(raw, "user_id", "sub", "payer_id")
		profile.DisplayName = firstString(raw, "name", "given_name")
		profile.Email = firstString(raw, "email")
		profile.EmailVerified = claimBool(raw["verified"]) || claimBool(raw["email_verified"])
		if profile.Email == "" {
			if list, ok := raw["emails"].([]any); ok {
				for _, item := range list {
					if m, ok := item.(map[string]any); ok {
						if val := firstString(m, "value"); val != "" {
							profile.Email = val
							if claimBool(m["confirmed"]) {
								profile.EmailVerified = true
							}
							if claimBool(m["primary"]) {
								break
							}
						}
					}
				}
			}
		}
	case PresetSpotify:
		profile.Subject = firstString(raw, "id")
		profile.DisplayName = firstString(raw, "display_name", "id")
		profile.Email = firstString(raw, "email")
		profile.EmailVerified = false
		if imgs, ok := raw["images"].([]any); ok && len(imgs) > 0 {
			if m, ok := imgs[0].(map[string]any); ok {
				profile.AvatarURL = firstString(m, "url")
			}
		}
	case PresetBitbucket:
		profile.Subject = firstString(raw, "uuid", "account_id")
		profile.DisplayName = firstString(raw, "display_name", "nickname", "username")
		if links := nestedMap(raw, "links"); links != nil {
			if av := nestedMap(links, "avatar"); av != nil {
				profile.AvatarURL = firstString(av, "href")
			}
		}
		profile.EmailVerified = false
		if email := c.fetchBitbucketPrimaryEmail(ctx, p, token.AccessToken); email != "" {
			profile.Email = email
			profile.EmailVerified = true
		}
	case PresetZoom:
		profile.Subject = firstString(raw, "id")
		profile.DisplayName = firstString(raw, "display_name")
		if profile.DisplayName == "" {
			profile.DisplayName = joinName(firstString(raw, "first_name"), firstString(raw, "last_name"))
		}
		profile.Email = firstString(raw, "email")
		profile.EmailVerified = claimBoolOrOne(raw["verified"])
		profile.AvatarURL = firstString(raw, "pic_url")
	case PresetDropbox:
		profile.Subject = firstString(raw, "account_id")
		if nameObj := nestedMap(raw, "name"); nameObj != nil {
			profile.DisplayName = firstString(nameObj, "display_name", "abbreviated_name")
		}
		profile.Email = firstString(raw, "email")
		profile.EmailVerified = claimBool(raw["email_verified"])
		profile.AvatarURL = firstString(raw, "profile_photo_url")
	case PresetInstagram:
		profile.Subject = firstString(raw, "user_id", "id")
		if profile.Subject == "" {
			profile.Subject = fmtAnyID(raw["id"])
		}
		profile.DisplayName = firstString(raw, "name", "username")
		profile.AvatarURL = firstString(raw, "profile_picture_url")
	case PresetPinterest:
		profile.Subject = firstString(raw, "id", "username")
		profile.DisplayName = firstString(raw, "business_name", "username")
		profile.AvatarURL = firstString(raw, "profile_image")
	case PresetEbay:
		profile.Subject = firstString(raw, "userId", "id")
		profile.DisplayName = firstString(raw, "username")
		if ind := nestedMap(raw, "individualAccount"); ind != nil {
			profile.Email = firstString(ind, "email")
			if profile.DisplayName == "" {
				profile.DisplayName = joinName(firstString(ind, "firstName"), firstString(ind, "lastName"))
			}
		}
		if profile.Email == "" {
			if biz := nestedMap(raw, "businessAccount"); biz != nil {
				profile.Email = firstString(biz, "email")
			}
		}
		profile.EmailVerified = false
	case PresetVK:
		if list, ok := raw["response"].([]any); ok && len(list) > 0 {
			if u, ok := list[0].(map[string]any); ok {
				profile.Subject = fmtAnyID(u["id"])
				profile.DisplayName = joinName(firstString(u, "first_name"), firstString(u, "last_name"))
				if profile.DisplayName == "" {
					profile.DisplayName = firstString(u, "screen_name")
				}
				profile.AvatarURL = firstString(u, "photo_200", "photo_100")
			}
		}
		if profile.Subject == "" && token.Raw != nil {
			profile.Subject = fmtAnyID(token.Raw["user_id"])
		}
		if token.Raw != nil {
			profile.Email = firstString(token.Raw, "email")
		}
		profile.EmailVerified = false
	case PresetYandex:
		profile.Subject = fmtAnyID(raw["id"])
		profile.DisplayName = firstString(raw, "display_name", "real_name", "login")
		profile.Email = firstString(raw, "default_email")
		profile.EmailVerified = false
		if avID := firstString(raw, "default_avatar_id"); avID != "" && !claimBool(raw["is_avatar_empty"]) {
			profile.AvatarURL = fmt.Sprintf("https://avatars.yandex.net/get-yapic/%s/islands-200", avID)
		}
	case PresetBattlenet:
		profile.Subject = firstString(raw, "sub")
		if profile.Subject == "" {
			profile.Subject = fmtAnyID(raw["id"])
		}
		profile.DisplayName = firstString(raw, "battletag")
	case PresetStackOverflow:
		if items, ok := raw["items"].([]any); ok && len(items) > 0 {
			if u, ok := items[0].(map[string]any); ok {
				profile.Subject = fmtAnyID(u["account_id"])
				if profile.Subject == "" {
					profile.Subject = fmtAnyID(u["user_id"])
				}
				profile.DisplayName = firstString(u, "display_name")
				profile.AvatarURL = firstString(u, "profile_image")
			}
		}
	case PresetAsana:
		data := nestedMap(raw, "data")
		if data == nil {
			data = raw
		}
		profile.Subject = firstString(data, "gid", "id")
		profile.DisplayName = firstString(data, "name")
		profile.Email = firstString(data, "email")
		profile.EmailVerified = false
		if photo := nestedMap(data, "photo"); photo != nil {
			profile.AvatarURL = firstString(photo, "image_128x128", "image_60x60")
		}
	case PresetPatreon:
		data := nestedMap(raw, "data")
		if data == nil {
			data = raw
		}
		profile.Subject = fmtAnyID(data["id"])
		if attrs := nestedMap(data, "attributes"); attrs != nil {
			profile.DisplayName = firstString(attrs, "full_name", "vanity")
			profile.Email = firstString(attrs, "email")
			profile.EmailVerified = claimBool(attrs["is_email_verified"])
			profile.AvatarURL = firstString(attrs, "image_url", "thumb_url")
		}
	case PresetUber:
		profile.Subject = firstString(raw, "uuid", "rider_id")
		profile.DisplayName = joinName(firstString(raw, "first_name"), firstString(raw, "last_name"))
		profile.Email = firstString(raw, "email")
		profile.EmailVerified = claimBool(raw["email_verified"])
		profile.AvatarURL = firstString(raw, "picture")
	case PresetCoinbase:
		data := nestedMap(raw, "data")
		if data == nil {
			data = raw
		}
		profile.Subject = firstString(data, "id")
		profile.DisplayName = firstString(data, "name", "username")
		profile.Email = firstString(data, "email")
		profile.EmailVerified = false
		profile.AvatarURL = firstString(data, "avatar_url")
	case PresetStrava:
		profile.Subject = fmtAnyID(raw["id"])
		profile.DisplayName = joinName(firstString(raw, "firstname"), firstString(raw, "lastname"))
		if profile.DisplayName == "" {
			profile.DisplayName = firstString(raw, "username")
		}
		profile.AvatarURL = firstString(raw, "profile", "profile_medium")
	case PresetFitbit:
		u := nestedMap(raw, "user")
		if u == nil {
			u = raw
		}
		profile.Subject = firstString(u, "encodedId", "id")
		profile.DisplayName = firstString(u, "fullName", "displayName")
		profile.AvatarURL = firstString(u, "avatar150", "avatar")
	case PresetMailchimp:
		profile.Subject = fmtAnyID(raw["user_id"])
		if profile.Subject == "" {
			profile.Subject = firstString(raw, "accountname")
		}
		if login := nestedMap(raw, "login"); login != nil {
			profile.DisplayName = firstString(login, "login_name", "email")
			profile.Email = firstString(login, "email")
			if profile.Subject == "" {
				profile.Subject = fmtAnyID(login["login_id"])
			}
		}
		if profile.DisplayName == "" {
			profile.DisplayName = firstString(raw, "accountname")
		}
		profile.EmailVerified = false
	case PresetHeroku:
		profile.Subject = firstString(raw, "id")
		profile.DisplayName = firstString(raw, "name", "email")
		profile.Email = firstString(raw, "email")
		profile.EmailVerified = claimBool(raw["verified"])
	case PresetPipedrive:
		data := nestedMap(raw, "data")
		if data == nil {
			data = raw
		}
		profile.Subject = fmtAnyID(data["id"])
		profile.DisplayName = firstString(data, "name")
		profile.Email = firstString(data, "email")
		profile.EmailVerified = false
		profile.AvatarURL = firstString(data, "icon_url")
	case PresetMailru:
		profile.Subject = fmtAnyID(raw["id"])
		if profile.Subject == "" {
			profile.Subject = firstString(raw, "client_id")
		}
		profile.DisplayName = firstString(raw, "name", "nickname")
		if profile.DisplayName == "" {
			profile.DisplayName = joinName(firstString(raw, "first_name"), firstString(raw, "last_name"))
		}
		profile.Email = firstString(raw, "email")
		profile.EmailVerified = false
		profile.AvatarURL = firstString(raw, "image")
	case PresetFoursquare:
		u := raw
		if resp := nestedMap(raw, "response"); resp != nil {
			if user := nestedMap(resp, "user"); user != nil {
				u = user
			}
		}
		profile.Subject = fmtAnyID(u["id"])
		profile.DisplayName = joinName(firstString(u, "firstName"), firstString(u, "lastName"))
		if contact := nestedMap(u, "contact"); contact != nil {
			profile.Email = firstString(contact, "email")
		}
		if photo := nestedMap(u, "photo"); photo != nil {
			if pfx, sfx := firstString(photo, "prefix"), firstString(photo, "suffix"); pfx != "" && sfx != "" {
				profile.AvatarURL = pfx + "200x200" + sfx
			}
		}
		profile.EmailVerified = false
	case PresetOpenStreetMap:
		u := nestedMap(raw, "user")
		if u == nil {
			u = raw
		}
		profile.Subject = fmtAnyID(u["id"])
		profile.DisplayName = firstString(u, "display_name")
		if img := nestedMap(u, "img"); img != nil {
			profile.AvatarURL = firstString(img, "href")
		}
	case PresetSplitwise:
		u := nestedMap(raw, "user")
		if u == nil {
			u = raw
		}
		profile.Subject = fmtAnyID(u["id"])
		profile.DisplayName = joinName(firstString(u, "first_name"), firstString(u, "last_name"))
		profile.Email = firstString(u, "email")
		profile.EmailVerified = false
		if pic := nestedMap(u, "picture"); pic != nil {
			profile.AvatarURL = firstString(pic, "medium", "large", "small")
		}
	case PresetBadgr:
		u := raw
		if res, ok := raw["result"].([]any); ok && len(res) > 0 {
			if m, ok := res[0].(map[string]any); ok {
				u = m
			}
		}
		profile.Subject = firstString(u, "entityId", "id")
		profile.DisplayName = joinName(firstString(u, "firstName"), firstString(u, "lastName"))
		if emails, ok := u["emails"].([]any); ok {
			for _, item := range emails {
				if em, ok := item.(map[string]any); ok {
					addr := firstString(em, "email")
					if addr == "" {
						continue
					}
					if claimBool(em["primary"]) && claimBool(em["verified"]) {
						profile.Email = addr
						profile.EmailVerified = true
						break
					}
					if profile.Email == "" {
						profile.Email = addr
						profile.EmailVerified = claimBool(em["verified"])
					}
				}
			}
		}
	default: // oidc / custom / overridden userinfo
		profile.Subject = firstString(raw, "sub", "id", "userid")
		if profile.Subject == "" {
			profile.Subject = fmtAnyID(raw["id"])
		}
		profile.DisplayName = firstString(raw, "name", "preferred_username", "nickname", "login")
		profile.Email = firstString(raw, "email")
		profile.AvatarURL = firstString(raw, "picture", "avatar_url")
	}

	return profile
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

func (c *Client) fetchBitbucketPrimaryEmail(ctx context.Context, p *Provider, accessToken string) string {
	endpoint := p.bitbucketEmailsURL
	if endpoint == "" {
		endpoint = defaultBitbucketEmailsURL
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
	var resp struct {
		Values []struct {
			Email       string `json:"email"`
			IsPrimary   bool   `json:"is_primary"`
			IsConfirmed bool   `json:"is_confirmed"`
		} `json:"values"`
	}
	if err := decodeJSONStrict(body, &resp); err != nil {
		return ""
	}
	for _, e := range resp.Values {
		if e.IsPrimary && e.IsConfirmed && strings.TrimSpace(e.Email) != "" {
			return strings.TrimSpace(e.Email)
		}
	}
	for _, e := range resp.Values {
		if e.IsConfirmed && strings.TrimSpace(e.Email) != "" {
			return strings.TrimSpace(e.Email)
		}
	}
	return ""
}

func (c *Client) fetchIDTokenProfile(ctx context.Context, p *Provider, token TokenResponse, opts FetchProfileOptions) (ExternalProfile, error) {
	if strings.TrimSpace(token.IDToken) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: %s id_token is required", ErrInvalidIDToken, p.kind)
	}
	profile, err := VerifyIDToken(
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
	// Azure AD B2C commonly puts the user's email inside an `emails` string array claim.
	if profile.Email == "" && profile.RawClaims != nil {
		if emails, ok := profile.RawClaims["emails"].([]any); ok {
			for _, item := range emails {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					profile.Email = strings.TrimSpace(s)
					break
				}
			}
		}
	}
	return profile, nil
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

func (c *Client) fetchWithingsTokenProfile(p *Provider, token TokenResponse) (ExternalProfile, error) {
	if token.Raw == nil {
		return ExternalProfile{}, fmt.Errorf("%w: withings token response missing userid", ErrUserInfoFailed)
	}
	src := token.Raw
	if nested := nestedMap(token.Raw, "body"); nested != nil {
		src = nested
	}
	uid := fmtAnyID(src["userid"])
	if uid == "" {
		return ExternalProfile{}, fmt.Errorf("%w: withings userid missing", ErrUserInfoFailed)
	}
	return ExternalProfile{
		Issuer:      p.issuer,
		Subject:     uid,
		DisplayName: "withings_" + uid,
		RawClaims:   src,
	}, nil
}

func (c *Client) fetchShopifyProfile(ctx context.Context, p *Provider, token TokenResponse) (ExternalProfile, error) {
	if token.Raw != nil {
		if assoc := nestedMap(token.Raw, "associated_user"); assoc != nil {
			sub := fmtAnyID(assoc["id"])
			if sub != "" {
				return ExternalProfile{
					Issuer:        p.issuer,
					Subject:       sub,
					Email:         firstString(assoc, "email"),
					EmailVerified: claimBool(assoc["email_verified"]),
					DisplayName:   joinName(firstString(assoc, "first_name"), firstString(assoc, "last_name")),
					RawClaims:     assoc,
				}, nil
			}
		}
	}
	if strings.TrimSpace(token.AccessToken) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: shopify access_token is required", ErrUserInfoFailed)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.userInfoURL, nil)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, p.id, err)
	}
	req.Header.Set("X-Shopify-Access-Token", token.AccessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return ExternalProfile{}, safeHTTPStageError(ErrUserInfoFailed, p.id, status, err)
	}
	raw, err := decodeJSONObject(body)
	if err != nil {
		return ExternalProfile{}, fmt.Errorf("%w: invalid shopify shop JSON: %w", ErrUserInfoFailed, err)
	}
	shop := nestedMap(raw, "shop")
	if shop == nil {
		shop = raw
	}
	return ExternalProfile{
		Issuer:      p.issuer,
		Subject:     fmtAnyID(shop["id"]),
		Email:       firstString(shop, "email"),
		DisplayName: firstString(shop, "name", "shop_owner", "myshopify_domain"),
		RawClaims:   raw,
	}, nil
}

func (c *Client) fetchOdnoklassnikiProfile(ctx context.Context, p *Provider, token TokenResponse) (ExternalProfile, error) {
	if strings.TrimSpace(token.AccessToken) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: odnoklassniki access_token is required", ErrUserInfoFailed)
	}
	u, err := url.Parse(p.userInfoURL)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, p.id, err)
	}
	q := u.Query()
	params := map[string]string{
		"method": "users.getCurrentUser",
		"format": "json",
	}
	if p.apiKey != "" {
		params["application_key"] = p.apiKey
	}
	keys := make([]string, 0, len(params))
	for k, v := range params {
		q.Set(k, v)
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(params[k])
	}
	// OK.ru API protocol requires MD5(sorted_params + MD5(access_token + client_secret)).
	secSum := md5.Sum([]byte(token.AccessToken + p.clientSecret))
	sigSum := md5.Sum([]byte(b.String() + hex.EncodeToString(secSum[:])))
	q.Set("sig", hex.EncodeToString(sigSum[:]))
	q.Set("access_token", token.AccessToken)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, p.id, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return ExternalProfile{}, safeHTTPStageError(ErrUserInfoFailed, p.id, status, err)
	}
	raw, err := decodeJSONObject(body)
	if err != nil {
		return ExternalProfile{}, fmt.Errorf("%w: invalid ok.ru JSON: %w", ErrUserInfoFailed, err)
	}
	if _, hasErr := raw["error_code"]; hasErr {
		return ExternalProfile{}, fmt.Errorf("%w: odnoklassniki API error", ErrUserInfoFailed)
	}
	name := firstString(raw, "name")
	if name == "" {
		name = joinName(firstString(raw, "first_name"), firstString(raw, "last_name"))
	}
	return ExternalProfile{
		Issuer:      p.issuer,
		Subject:     firstString(raw, "uid", "id"),
		Email:       firstString(raw, "email"),
		DisplayName: name,
		AvatarURL:   firstString(raw, "pic_2", "pic_1"),
		RawClaims:   raw,
	}, nil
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

func nestedMap(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	if sub, ok := m[key].(map[string]any); ok {
		return sub
	}
	return nil
}

func joinName(first, last string) string {
	return strings.TrimSpace(strings.TrimSpace(first) + " " + strings.TrimSpace(last))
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

func claimBoolOrOne(v any) bool {
	if claimBool(v) {
		return true
	}
	if n, ok := v.(json.Number); ok {
		return n.String() == "1"
	}
	return false
}
