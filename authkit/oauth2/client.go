package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastkit/errx"
	"github.com/fastabc/fastkit/jsonx"
	"github.com/fastabc/fastkit/syncx"
)

const userAgent = "FastIAM-AuthKit-OAuth2"

var (
	// ErrTokenExchangeFailed indicates the provider token endpoint rejected or omitted tokens.
	ErrTokenExchangeFailed = errors.New("oauth2: token exchange failed")
	// ErrUserInfoFailed indicates fetching or validating user profile claims failed.
	ErrUserInfoFailed = errors.New("oauth2: userinfo fetch failed")

	reservedAuthParams = map[string]struct{}{
		"client_id":             {},
		"client_secret":         {},
		"appid":                 {},
		"redirect_uri":          {},
		"response_type":         {},
		"response_mode":         {},
		"grant_type":            {},
		"scope":                 {},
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

// Driver implements provider-specific OAuth2/OIDC authorization, token exchange,
// and profile retrieval semantics. Hosts may register custom drivers via WithDriver.
type Driver interface {
	BuildAuthURL(c *Client, p *Provider, params AuthURLParams) (string, error)
	ExchangeCode(c *Client, ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error)
	FetchProfile(c *Client, ctx context.Context, p *Provider, token TokenResponse, opts FetchProfileOptions) (ExternalProfile, error)
}

// Client executes OAuth2/OIDC Relying Party protocol operations with singleflight-cached
// JWKS / OIDC Discovery metadata and pluggable provider drivers.
type Client struct {
	httpClient      *http.Client
	timeout         time.Duration
	allowPrivateIPs bool
	allowLoopback   bool
	now             func() time.Time
	drivers         map[string]Driver

	discoveryMu     sync.RWMutex
	discoveryCache  map[string]cachedDiscovery
	discoveryFlight syncx.Singleflight[string, OIDCDiscovery]

	jwksMu     sync.RWMutex
	jwksCache  map[string]cachedJWKS
	jwksFlight syncx.Singleflight[string, cachedJWKS]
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

// WithAllowLoopback permits loopback provider endpoints (for local development or testing).
func WithAllowLoopback(allow bool) ClientOption {
	return func(cl *Client) {
		cl.allowLoopback = allow
	}
}

// WithNow overrides the clock used for JWT expiry/nbf and metadata cache checks.
func WithNow(fn func() time.Time) ClientOption {
	return func(cl *Client) {
		if fn != nil {
			cl.now = fn
		}
	}
}

// WithDriver registers or overrides the protocol Driver for a provider kind.
func WithDriver(kind string, d Driver) ClientOption {
	return func(cl *Client) {
		k := strings.ToLower(strings.TrimSpace(kind))
		if k != "" && d != nil {
			if cl.drivers == nil {
				cl.drivers = make(map[string]Driver)
			}
			cl.drivers[k] = d
		}
	}
}

// NewClient constructs a hardened OAuth2/OIDC Relying Party client.
func NewClient(opts ...ClientOption) *Client {
	cl := &Client{
		timeout: defaultHTTPTimeout,
		now:     time.Now,
		drivers: defaultDrivers(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(cl)
		}
	}
	if cl.httpClient == nil {
		cl.httpClient = NewSafeHTTPClient(cl.timeout, cl.allowPrivateIPs, WithURLAllowLoopback(cl.allowLoopback))
	}
	return cl
}

func defaultDrivers() map[string]Driver {
	return map[string]Driver{
		PresetApple:         appleDriver{},
		PresetAzureADB2C:    azureADB2CDriver{},
		PresetWeChat:        wechatDriver{},
		PresetQQ:            qqDriver{},
		PresetVK:            vkDriver{},
		PresetOdnoklassniki: odnoklassnikiDriver{},
		PresetShopify:       shopifyDriver{},
		PresetWithings:      withingsDriver{},
	}
}

func (c *Client) driverFor(kind string) Driver {
	if c != nil && c.drivers != nil {
		if d, ok := c.drivers[kind]; ok && d != nil {
			return d
		}
	}
	return standardDriver{}
}

// BuildAuthURL constructs the provider authorization redirect URL with CSRF state, optional PKCE S256, and nonce.
func (c *Client) BuildAuthURL(p *Provider, params AuthURLParams) (string, error) {
	if p == nil {
		return "", ErrInvalidProviderConfig
	}
	if strings.TrimSpace(params.State) == "" {
		return "", errors.New("oauth2: state is required")
	}
	if err := ValidateRedirectURL(strings.TrimSpace(params.RedirectURI), WithURLAllowPrivateIPs(c.allowPrivateIPs)); err != nil {
		return "", fmt.Errorf("oauth2: invalid redirect_uri: %w", err)
	}
	return c.driverFor(p.kind).BuildAuthURL(c, p, params)
}

// ExchangeCode exchanges an authorization code at the provider's token endpoint with PKCE verifier support.
func (c *Client) ExchangeCode(ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	if p == nil {
		return TokenResponse{}, ErrInvalidProviderConfig
	}
	if strings.TrimSpace(params.Code) == "" {
		return TokenResponse{}, fmt.Errorf("%w: authorization code is required", ErrTokenExchangeFailed)
	}
	if p.kind != PresetWeChat {
		if err := ValidateRedirectURL(strings.TrimSpace(params.RedirectURI), WithURLAllowPrivateIPs(c.allowPrivateIPs)); err != nil {
			return TokenResponse{}, fmt.Errorf("oauth2: invalid redirect_uri: %w", err)
		}
	}
	return c.driverFor(p.kind).ExchangeCode(c, ctx, p, params)
}

// FetchUserInfo retrieves and normalizes the external identity profile for token.
func (c *Client) FetchUserInfo(ctx context.Context, p *Provider, token TokenResponse, opts FetchProfileOptions) (ExternalProfile, error) {
	if p == nil {
		return ExternalProfile{}, ErrInvalidProviderConfig
	}

	var idProfile *ExternalProfile
	if p.kind != PresetApple && p.kind != PresetAzureADB2C && p.jwksURL != "" {
		if strings.TrimSpace(token.IDToken) != "" {
			verified, err := c.fetchIDTokenProfile(ctx, p, token, opts)
			if err != nil {
				return ExternalProfile{}, err
			}
			idProfile = &verified
		} else if p.kind == PresetOIDC && strings.TrimSpace(opts.Nonce) != "" {
			return ExternalProfile{}, fmt.Errorf("%w: oidc id_token is required to verify nonce", ErrInvalidIDToken)
		}
	}

	var (
		profile ExternalProfile
		err     error
	)
	if idProfile != nil && p.userInfoURL == "" && p.kind != PresetApple && p.kind != PresetAzureADB2C && p.kind != PresetWithings {
		profile = *idProfile
	} else {
		profile, err = c.driverFor(p.kind).FetchProfile(c, ctx, p, token, opts)
		if err != nil {
			return ExternalProfile{}, err
		}
	}

	if idProfile != nil {
		if err := mergeIDTokenProfile(&profile, *idProfile); err != nil {
			return ExternalProfile{}, err
		}
	}

	profile.Subject = strings.TrimSpace(profile.Subject)
	profile.Email = strings.ToLower(strings.TrimSpace(profile.Email))
	profile.DisplayName = strings.TrimSpace(profile.DisplayName)
	profile.AvatarURL = sanitizeAvatarURL(profile.AvatarURL)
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

func mergeIDTokenProfile(profile *ExternalProfile, idProfile ExternalProfile) error {
	if profile.Subject != "" && idProfile.Subject != "" && strings.TrimSpace(profile.Subject) != strings.TrimSpace(idProfile.Subject) {
		return fmt.Errorf("%w: userinfo subject does not match id_token sub", ErrInvalidIDToken)
	}
	if profile.Subject == "" {
		profile.Subject = idProfile.Subject
	}
	if profile.Issuer == "" {
		profile.Issuer = idProfile.Issuer
	}
	if profile.Email == "" {
		profile.Email = idProfile.Email
		profile.EmailVerified = idProfile.EmailVerified
	} else if !profile.EmailVerified && strings.EqualFold(profile.Email, idProfile.Email) && idProfile.EmailVerified {
		profile.EmailVerified = true
	}
	if profile.DisplayName == "" {
		profile.DisplayName = idProfile.DisplayName
	}
	if profile.AvatarURL == "" {
		profile.AvatarURL = idProfile.AvatarURL
	}
	return nil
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

// flexInt64 unmarshals JSON numbers or numeric strings (e.g. Naver/QQ `"expires_in":"3600"`).
type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		unquoted, err := strconv.Unquote(s)
		if err != nil {
			return err
		}
		unquoted = strings.TrimSpace(unquoted)
		if unquoted == "" {
			return nil
		}
		v, err := strconv.ParseInt(unquoted, 10, 64)
		if err != nil {
			return err
		}
		*f = flexInt64(v)
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt64(v)
	return nil
}

func parseFlexInt64(v any) int64 {
	switch t := v.(type) {
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return n
		}
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64); err == nil {
			return n
		}
	case float64:
		return int64(t)
	}
	return 0
}

func decodeJSONObject(body []byte) (map[string]any, error) {
	if err := jsonx.DecodeBytes(body, maxResponseBytes, new(json.RawMessage), jsonx.Options{
		RequireObject: true,
		RejectNull:    true,
		DuplicateKeys: jsonx.StructFold,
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

func escapePathSegments(raw string) (string, bool) {
	parts := strings.Split(raw, "/")
	if len(parts) == 0 {
		return "", false
	}
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
		out = append(out, url.PathEscape(seg))
	}
	return strings.Join(out, "/"), true
}

func sanitizeAvatarURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 2048 {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Host == "" {
		return ""
	}
	if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		return ""
	}
	return s
}

func buildStandardAuthURL(p *Provider, params AuthURLParams, extraApply func(url.Values)) (string, error) {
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
	q.Set("client_id", p.clientID)
	q.Set("redirect_uri", strings.TrimSpace(params.RedirectURI))
	q.Set("response_type", "code")
	q.Set("state", strings.TrimSpace(params.State))
	if len(scopes) > 0 {
		sep := p.scopeSeparator
		if sep == "" {
			sep = " "
		}
		q.Set("scope", strings.Join(scopes, sep))
	}
	if extraApply != nil {
		extraApply(q)
	}
	if nonce := strings.TrimSpace(params.Nonce); nonce != "" {
		q.Set("nonce", nonce)
	}
	if p.pkce {
		challenge := strings.TrimSpace(params.CodeChallenge)
		if challenge == "" {
			return "", fmt.Errorf("%w: code_challenge is required when PKCE is enabled", ErrInvalidProviderConfig)
		}
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", PKCEChallengeMethodS256)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
