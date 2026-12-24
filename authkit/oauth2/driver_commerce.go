package oauth2

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

type shopifyDriver struct{}

func (shopifyDriver) BuildAuthURL(_ *Client, p *Provider, params AuthURLParams) (string, error) {
	return buildStandardAuthURL(p, params, nil)
}

func (shopifyDriver) ExchangeCode(c *Client, ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	return c.exchangeStandard(ctx, p, strings.TrimSpace(params.Code), strings.TrimSpace(params.RedirectURI), strings.TrimSpace(params.CodeVerifier))
}

func (shopifyDriver) FetchProfile(c *Client, ctx context.Context, p *Provider, token TokenResponse, _ FetchProfileOptions) (ExternalProfile, error) {
	if token.Raw != nil {
		if assoc := nestedMap(token.Raw, "associated_user"); assoc != nil {
			if sub := fmtAnyID(assoc["id"]); sub != "" {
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

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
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

type withingsDriver struct{}

func (withingsDriver) BuildAuthURL(_ *Client, p *Provider, params AuthURLParams) (string, error) {
	return buildStandardAuthURL(p, params, nil)
}

func (withingsDriver) ExchangeCode(c *Client, ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	form := url.Values{}
	form.Set("action", "requesttoken")
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", p.clientID)
	if p.clientSecret != "" {
		form.Set("client_secret", p.clientSecret)
	}
	form.Set("code", strings.TrimSpace(params.Code))
	form.Set("redirect_uri", strings.TrimSpace(params.RedirectURI))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenResponse{}, safeRequestError(ErrTokenExchangeFailed, p.id, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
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
		ExpiresIn:    parseFlexInt64(src["expires_in"]),
		Scope:        firstString(src, "scope"),
		Raw:          rawObj,
	}, nil
}

func (withingsDriver) FetchProfile(c *Client, ctx context.Context, p *Provider, token TokenResponse, _ FetchProfileOptions) (ExternalProfile, error) {
	if p.userInfoURL != "" {
		return c.fetchStandardProfile(ctx, p, token)
	}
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

func extractEbayProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}
