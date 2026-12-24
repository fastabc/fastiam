package oauth2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fastabc/fastkit/errx"
	"github.com/fastabc/fastkit/jsonx"
)

type wechatDriver struct{}

func (wechatDriver) BuildAuthURL(_ *Client, p *Provider, params AuthURLParams) (string, error) {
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
	q.Set("appid", p.clientID)
	q.Set("redirect_uri", strings.TrimSpace(params.RedirectURI))
	q.Set("response_type", "code")
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, ","))
	}
	q.Set("state", strings.TrimSpace(params.State))
	u.RawQuery = q.Encode()
	u.Fragment = "wechat_redirect"
	return u.String(), nil
}

func (wechatDriver) ExchangeCode(c *Client, ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	u, err := url.Parse(p.tokenURL)
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, "wechat", err)
	}
	q := u.Query()
	q.Set("appid", p.clientID)
	q.Set("secret", p.clientSecret)
	q.Set("code", strings.TrimSpace(params.Code))
	q.Set("grant_type", "authorization_code")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, "wechat", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
	if err != nil {
		return TokenResponse{}, safeHTTPStageError(ErrTokenExchangeFailed, "wechat", status, err)
	}
	var parsed struct {
		AccessToken  string    `json:"access_token"`
		RefreshToken string    `json:"refresh_token"`
		ExpiresIn    flexInt64 `json:"expires_in"`
		Scope        string    `json:"scope"`
		OpenID       string    `json:"openid"`
		UnionID      string    `json:"unionid"`
		ErrCode      int       `json:"errcode"`
		ErrMsg       string    `json:"errmsg"`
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
		ExpiresIn:    int64(parsed.ExpiresIn),
		Scope:        parsed.Scope,
		OpenID:       parsed.OpenID,
		UnionID:      parsed.UnionID,
		Raw:          rawObj,
	}, nil
}

func (wechatDriver) FetchProfile(c *Client, ctx context.Context, p *Provider, token TokenResponse, _ FetchProfileOptions) (ExternalProfile, error) {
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

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
	if err != nil {
		return ExternalProfile{}, safeHTTPStageError(ErrUserInfoFailed, "wechat", status, err)
	}
	raw, err := decodeJSONObject(body)
	if err != nil {
		return ExternalProfile{}, fmt.Errorf("%w: wechat invalid userinfo response: %w", ErrUserInfoFailed, err)
	}
	if errCode := parseFlexInt64(raw["errcode"]); errCode != 0 {
		return ExternalProfile{}, fmt.Errorf("%w: wechat userinfo error %d", ErrUserInfoFailed, errCode)
	}
	subject := firstString(raw, "unionid")
	if subject == "" {
		subject = token.UnionID
	}
	if subject == "" {
		subject = firstString(raw, "openid")
	}
	if subject == "" {
		subject = token.OpenID
	}
	return ExternalProfile{
		Issuer:      p.issuer,
		Subject:     subject,
		DisplayName: firstString(raw, "nickname"),
		AvatarURL:   firstString(raw, "headimgurl"),
		RawClaims:   raw,
	}, nil
}

type qqDriver struct{}

func (qqDriver) BuildAuthURL(_ *Client, p *Provider, params AuthURLParams) (string, error) {
	return buildStandardAuthURL(p, params, nil)
}

func (qqDriver) ExchangeCode(c *Client, ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	u, err := url.Parse(p.tokenURL)
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, "qq", err)
	}
	q := u.Query()
	q.Set("grant_type", "authorization_code")
	q.Set("client_id", p.clientID)
	q.Set("client_secret", p.clientSecret)
	q.Set("code", strings.TrimSpace(params.Code))
	q.Set("redirect_uri", strings.TrimSpace(params.RedirectURI))
	q.Set("fmt", "json")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, "qq", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
	if err != nil {
		return TokenResponse{}, safeHTTPStageError(ErrTokenExchangeFailed, "qq", status, err)
	}

	var parsed struct {
		AccessToken  string    `json:"access_token"`
		RefreshToken string    `json:"refresh_token"`
		ExpiresIn    flexInt64 `json:"expires_in"`
		Error        flexInt64 `json:"error"`
		ErrorDesc    string    `json:"error_description"`
	}
	var rawObj map[string]any
	decErr := decodeJSONStrict(body, &parsed)
	if decErr == nil {
		rawObj, _ = decodeJSONObject(body)
	}
	if decErr != nil {
		if !errors.Is(decErr, jsonx.ErrInvalidJSON) {
			return TokenResponse{}, fmt.Errorf("%w: qq invalid token response: %w", ErrTokenExchangeFailed, decErr)
		}
		vals, err2 := url.ParseQuery(string(body))
		if err2 != nil {
			return TokenResponse{}, fmt.Errorf("%w: qq invalid token response", ErrTokenExchangeFailed)
		}
		rawObj = make(map[string]any, len(vals))
		for k, v := range vals {
			if len(v) > 0 {
				rawObj[k] = v[0]
			}
		}
		exp, _ := strconv.ParseInt(strings.TrimSpace(vals.Get("expires_in")), 10, 64)
		if errNum := parseFlexInt64(vals.Get("error")); errNum != 0 {
			return TokenResponse{}, fmt.Errorf("%w: qq error %d", ErrTokenExchangeFailed, errNum)
		}
		tok := strings.TrimSpace(vals.Get("access_token"))
		if tok == "" {
			return TokenResponse{}, fmt.Errorf("%w: qq access_token missing", ErrTokenExchangeFailed)
		}
		return TokenResponse{
			AccessToken:  tok,
			RefreshToken: vals.Get("refresh_token"),
			ExpiresIn:    exp,
			Raw:          rawObj,
		}, nil
	}

	if parsed.Error != 0 {
		return TokenResponse{}, fmt.Errorf("%w: qq error %d", ErrTokenExchangeFailed, int64(parsed.Error))
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return TokenResponse{}, fmt.Errorf("%w: qq access_token missing", ErrTokenExchangeFailed)
	}
	return TokenResponse{
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
		ExpiresIn:    int64(parsed.ExpiresIn),
		Raw:          rawObj,
	}, nil
}

func (qqDriver) FetchProfile(c *Client, ctx context.Context, p *Provider, token TokenResponse, _ FetchProfileOptions) (ExternalProfile, error) {
	if strings.TrimSpace(token.AccessToken) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: qq access_token is required", ErrUserInfoFailed)
	}
	openIDEndpoint := p.qqOpenIDURL
	if openIDEndpoint == "" {
		openIDEndpoint = defaultQQOpenIDURL
	}
	meURL, err := appendQuery(openIDEndpoint, map[string]string{
		"fmt":          "json",
		"access_token": token.AccessToken,
	})
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, "qq openid", err)
	}
	meReq, err := http.NewRequestWithContext(ctx, http.MethodGet, meURL, nil)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, "qq openid", err)
	}
	meReq.Header.Set("User-Agent", userAgent)

	meBody, status, err := doHTTP(c.httpClient, meReq, c.allowPrivateIPs, c.allowLoopback)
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

	uURL, err := appendQuery(p.userInfoURL, map[string]string{
		"access_token":       token.AccessToken,
		"oauth_consumer_key": p.clientID,
		"openid":             me.OpenID,
	})
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, "qq userinfo", err)
	}
	uReq, err := http.NewRequestWithContext(ctx, http.MethodGet, uURL, nil)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, "qq userinfo", err)
	}
	uReq.Header.Set("Accept", "application/json")
	uReq.Header.Set("User-Agent", userAgent)

	uBody, uStatus, err := doHTTP(c.httpClient, uReq, c.allowPrivateIPs, c.allowLoopback)
	if err != nil {
		return ExternalProfile{}, safeHTTPStageError(ErrUserInfoFailed, "qq userinfo", uStatus, err)
	}
	raw, err := decodeJSONObject(uBody)
	if err != nil {
		return ExternalProfile{}, fmt.Errorf("%w: invalid qq userinfo JSON: %w", ErrUserInfoFailed, err)
	}
	if ret := parseFlexInt64(raw["ret"]); ret != 0 {
		return ExternalProfile{}, fmt.Errorf("%w: qq userinfo error %d", ErrUserInfoFailed, ret)
	}
	raw["openid"] = me.OpenID
	avatar := firstString(raw, "figureurl_qq_2", "figureurl_qq_1")
	return ExternalProfile{
		Issuer:      p.issuer,
		Subject:     me.OpenID,
		DisplayName: firstString(raw, "nickname"),
		AvatarURL:   avatar,
		RawClaims:   raw,
	}, nil
}
