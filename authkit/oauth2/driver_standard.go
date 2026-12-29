package oauth2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fastabc/fastkit/jsonx"
)

type standardDriver struct{}

func (standardDriver) BuildAuthURL(_ *Client, p *Provider, params AuthURLParams) (string, error) {
	return buildStandardAuthURL(p, params, nil)
}

func (standardDriver) ExchangeCode(c *Client, ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	return c.exchangeStandard(ctx, p, strings.TrimSpace(params.Code), strings.TrimSpace(params.RedirectURI), strings.TrimSpace(params.CodeVerifier))
}

func (standardDriver) FetchProfile(c *Client, ctx context.Context, p *Provider, token TokenResponse, _ FetchProfileOptions) (ExternalProfile, error) {
	return c.fetchStandardProfile(ctx, p, token)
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

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
	if err != nil {
		return TokenResponse{}, safeHTTPStageError(ErrTokenExchangeFailed, p.id, status, err)
	}

	return parseStandardTokenResponse(p, body)
}

func parseStandardTokenResponse(p *Provider, body []byte) (TokenResponse, error) {
	var parsed struct {
		AccessToken  string    `json:"access_token"`
		TokenType    string    `json:"token_type"`
		RefreshToken string    `json:"refresh_token"`
		ExpiresIn    flexInt64 `json:"expires_in"`
		Scope        string    `json:"scope"`
		IDToken      string    `json:"id_token"`
		Error        string    `json:"error"`
	}
	var rawObj map[string]any
	decErr := decodeJSONStrict(body, &parsed)
	if decErr == nil {
		rawObj, _ = decodeJSONObject(body)
	}
	if decErr != nil {
		if !errors.Is(decErr, jsonx.ErrInvalidJSON) {
			return TokenResponse{}, fmt.Errorf("%w: %s invalid token response: %w", ErrTokenExchangeFailed, p.id, decErr)
		}
		vals, err2 := url.ParseQuery(string(body))
		if err2 != nil {
			return TokenResponse{}, fmt.Errorf("%w: %s invalid token response", ErrTokenExchangeFailed, p.id)
		}
		rawObj = make(map[string]any, len(vals))
		for k, v := range vals {
			if len(v) > 0 {
				rawObj[k] = v[0]
			}
		}
		if errCode := vals.Get("error"); errCode != "" {
			return TokenResponse{}, fmt.Errorf("%w: %s token endpoint rejected", ErrTokenExchangeFailed, p.id)
		}
		exp, _ := strconv.ParseInt(strings.TrimSpace(vals.Get("expires_in")), 10, 64)
		tok := TokenResponse{
			AccessToken:  vals.Get("access_token"),
			TokenType:    vals.Get("token_type"),
			RefreshToken: vals.Get("refresh_token"),
			ExpiresIn:    exp,
			Scope:        vals.Get("scope"),
			IDToken:      vals.Get("id_token"),
			Raw:          rawObj,
		}
		return validateTokenResponse(p, tok)
	}

	if parsed.Error != "" {
		return TokenResponse{}, fmt.Errorf("%w: %s token endpoint rejected", ErrTokenExchangeFailed, p.id)
	}
	tok := TokenResponse{
		AccessToken:  parsed.AccessToken,
		TokenType:    parsed.TokenType,
		RefreshToken: parsed.RefreshToken,
		ExpiresIn:    int64(parsed.ExpiresIn),
		Scope:        parsed.Scope,
		IDToken:      parsed.IDToken,
		Raw:          rawObj,
	}
	return validateTokenResponse(p, tok)
}

func validateTokenResponse(p *Provider, tok TokenResponse) (TokenResponse, error) {
	if strings.TrimSpace(tok.AccessToken) == "" {
		if !(p.usesIDToken && strings.TrimSpace(tok.IDToken) != "") {
			return TokenResponse{}, fmt.Errorf("%w: %s token missing", ErrTokenExchangeFailed, p.id)
		}
	}
	return tok, nil
}

func (c *Client) fetchStandardProfile(ctx context.Context, p *Provider, token TokenResponse) (ExternalProfile, error) {
	if strings.TrimSpace(token.AccessToken) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: access_token is required", ErrUserInfoFailed)
	}
	req, err := buildUserInfoRequest(ctx, p, token.AccessToken)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrUserInfoFailed, p.id, err)
	}
	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
	if err != nil {
		return ExternalProfile{}, safeHTTPStageError(ErrUserInfoFailed, p.id, status, err)
	}
	raw, err := decodeJSONObject(body)
	if err != nil {
		return ExternalProfile{}, fmt.Errorf("%w: invalid JSON userinfo: %w", ErrUserInfoFailed, err)
	}
	return c.extractProfileByKind(ctx, p, token, raw), nil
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
		var err error
		endpoint, err = appendQuery(endpoint, map[string]string{"access_token": accessToken})
		if err != nil {
			return nil, err
		}
	case PresetFoursquare:
		var err error
		endpoint, err = appendQueryDefaults(endpoint, map[string]string{"oauth_token": accessToken}, map[string]string{"v": "20260101"})
		if err != nil {
			return nil, err
		}
	case PresetStackOverflow:
		extra := map[string]string{"access_token": accessToken}
		if p.apiKey != "" {
			extra["key"] = p.apiKey
		}
		var err error
		endpoint, err = appendQueryDefaults(endpoint, extra, map[string]string{"site": "stackoverflow"})
		if err != nil {
			return nil, err
		}
	}

	var (
		req *http.Request
		err error
	)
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
		// Access token is passed via provider-specified query parameter.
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

func appendQuery(endpoint string, set map[string]string) (string, error) {
	return appendQueryDefaults(endpoint, set, nil)
}

func appendQueryDefaults(endpoint string, set, defaults map[string]string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range set {
		q.Set(k, v)
	}
	for k, v := range defaults {
		if q.Get(k) == "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type profileExtractor func(ctx context.Context, c *Client, p *Provider, token TokenResponse, raw map[string]any, profile *ExternalProfile)

var standardProfileExtractors = map[string]profileExtractor{
	PresetGitHub:        extractGitHubProfile,
	PresetBitbucket:     extractBitbucketProfile,
	PresetGoogle:        extractOIDCStandardProfile,
	PresetLinkedIn:      extractOIDCStandardProfile,
	PresetGitLab:        extractOIDCStandardProfile,
	PresetYahoo:         extractOIDCStandardProfile,
	PresetTwitch:        extractOIDCStandardProfile,
	PresetAsgardeo:      extractOIDCStandardProfile,
	PresetRakuten:       extractOIDCStandardProfile,
	PresetCERN:          extractOIDCStandardProfile,
	PresetFacebook:      extractFacebookProfile,
	PresetMicrosoft:     extractMicrosoftProfile,
	PresetX:             extractXProfile,
	PresetDiscord:       extractDiscordProfile,
	PresetSlack:         extractSlackProfile,
	PresetAmazon:        extractAmazonProfile,
	PresetAWSCognito:    extractAWSCognitoProfile,
	PresetPayPal:        extractPayPalProfile,
	PresetSpotify:       extractSpotifyProfile,
	PresetZoom:          extractZoomProfile,
	PresetDropbox:       extractDropboxProfile,
	PresetInstagram:     extractInstagramProfile,
	PresetPinterest:     extractPinterestProfile,
	PresetEbay:          extractEbayProfile,
	PresetLine:          extractLineProfile,
	PresetKakao:         extractKakaoProfile,
	PresetNaver:         extractNaverProfile,
	PresetYandex:        extractYandexProfile,
	PresetMailru:        extractMailruProfile,
	PresetBattlenet:     extractBattlenetProfile,
	PresetStackOverflow: extractStackOverflowProfile,
	PresetAsana:         extractAsanaProfile,
	PresetPatreon:       extractPatreonProfile,
	PresetUber:          extractUberProfile,
	PresetCoinbase:      extractCoinbaseProfile,
	PresetStrava:        extractStravaProfile,
	PresetFitbit:        extractFitbitProfile,
	PresetMailchimp:     extractMailchimpProfile,
	PresetHeroku:        extractHerokuProfile,
	PresetPipedrive:     extractPipedriveProfile,
	PresetFoursquare:    extractFoursquareProfile,
	PresetOpenStreetMap: extractOpenStreetMapProfile,
	PresetSplitwise:     extractSplitwiseProfile,
	PresetBadgr:         extractBadgrProfile,
}

func (c *Client) extractProfileByKind(ctx context.Context, p *Provider, token TokenResponse, raw map[string]any) ExternalProfile {
	profile := ExternalProfile{
		Issuer:        p.issuer,
		EmailVerified: claimBool(raw["email_verified"]),
		RawClaims:     raw,
	}
	if fn, ok := standardProfileExtractors[p.kind]; ok {
		fn(ctx, c, p, token, raw, &profile)
		return profile
	}
	extractDefaultProfile(raw, &profile)
	return profile
}
