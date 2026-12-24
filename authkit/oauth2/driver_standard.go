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

func extractDefaultProfile(raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "sub", "id", "userid")
	if profile.Subject == "" {
		profile.Subject = fmtAnyID(raw["id"])
	}
	profile.DisplayName = firstString(raw, "name", "preferred_username", "nickname", "login")
	profile.Email = firstString(raw, "email")
	profile.AvatarURL = firstString(raw, "picture", "avatar_url")
}

func extractOIDCStandardProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "sub", "cern_upn")
	if profile.Subject == "" {
		profile.Subject = fmtAnyID(raw["id"])
	}
	profile.DisplayName = firstString(raw, "name")
	if profile.DisplayName == "" {
		profile.DisplayName = joinName(firstString(raw, "given_name"), firstString(raw, "family_name"))
	}
	if profile.DisplayName == "" {
		profile.DisplayName = firstString(raw, "preferred_username", "nickname", "username")
	}
	profile.Email = firstString(raw, "email")
	profile.AvatarURL = firstString(raw, "picture", "avatar_url")
}

func extractGitHubProfile(ctx context.Context, c *Client, p *Provider, token TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}

func extractBitbucketProfile(ctx context.Context, c *Client, p *Provider, token TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}

func extractFacebookProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "id")
	profile.DisplayName = firstString(raw, "name")
	profile.Email = firstString(raw, "email")
	if pic := nestedMap(raw, "picture"); pic != nil {
		if data := nestedMap(pic, "data"); data != nil {
			profile.AvatarURL = firstString(data, "url")
		}
	}
}

func extractMicrosoftProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "id", "sub")
	profile.DisplayName = firstString(raw, "displayName", "name")
	profile.Email = firstString(raw, "mail", "userPrincipalName", "email")
}

func extractXProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	data := nestedMap(raw, "data")
	if data == nil {
		data = raw
	}
	profile.Subject = fmtAnyID(data["id"])
	profile.DisplayName = firstString(data, "name", "username")
	profile.Email = firstString(data, "confirmed_email", "email")
	profile.EmailVerified = firstString(data, "confirmed_email") != ""
	profile.AvatarURL = firstString(data, "profile_image_url")
}

func extractDiscordProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = fmtAnyID(raw["id"])
	profile.DisplayName = firstString(raw, "global_name", "username")
	profile.Email = firstString(raw, "email")
	profile.EmailVerified = claimBool(raw["verified"])
	if av := firstString(raw, "avatar"); av != "" {
		if strings.HasPrefix(av, "https://") || strings.HasPrefix(av, "http://") {
			profile.AvatarURL = av
		} else if profile.Subject != "" {
			profile.AvatarURL = fmt.Sprintf("https://cdn.discordapp.com/avatars/%s/%s.png", url.PathEscape(profile.Subject), url.PathEscape(av))
		}
	}
}

func extractSlackProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "sub", "https://slack.com/user_id", "user_id")
	profile.DisplayName = firstString(raw, "name", "given_name")
	profile.Email = firstString(raw, "email")
	profile.AvatarURL = firstString(raw, "picture", "https://slack.com/user_image_192")
}

func extractAmazonProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "user_id", "id")
	profile.DisplayName = firstString(raw, "name")
	profile.Email = firstString(raw, "email")
	profile.EmailVerified = false
}

func extractAWSCognitoProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "sub", "username")
	profile.DisplayName = firstString(raw, "name", "preferred_username", "username")
	profile.Email = firstString(raw, "email")
	profile.AvatarURL = firstString(raw, "picture")
}

func extractPayPalProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "user_id", "sub", "payer_id")
	profile.DisplayName = firstString(raw, "name", "given_name")
	profile.Email = firstString(raw, "email")
	profile.EmailVerified = claimBool(raw["verified"]) || claimBool(raw["email_verified"])
	if profile.Email == "" {
		if list, ok := raw["emails"].([]any); ok {
			profile.Email, profile.EmailVerified = selectBestEmail(list, "value", "confirmed", "primary")
		}
	}
}

func selectBestEmail(list []any, addrKey, verifiedKey, primaryKey string) (string, bool) {
	var bestEmail string
	var bestVerified, bestPrimary bool
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		val := firstString(m, addrKey)
		if val == "" {
			continue
		}
		verified, primary := claimBool(m[verifiedKey]), claimBool(m[primaryKey])
		if bestEmail == "" ||
			(verified && !bestVerified) ||
			(verified == bestVerified && primary && !bestPrimary) {
			bestEmail, bestVerified, bestPrimary = val, verified, primary
		}
	}
	return bestEmail, bestVerified
}

func extractSpotifyProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "id")
	profile.DisplayName = firstString(raw, "display_name", "id")
	profile.Email = firstString(raw, "email")
	profile.EmailVerified = false
	if imgs, ok := raw["images"].([]any); ok && len(imgs) > 0 {
		if m, ok := imgs[0].(map[string]any); ok {
			profile.AvatarURL = firstString(m, "url")
		}
	}
}

func extractZoomProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "id")
	profile.DisplayName = firstString(raw, "display_name")
	if profile.DisplayName == "" {
		profile.DisplayName = joinName(firstString(raw, "first_name"), firstString(raw, "last_name"))
	}
	profile.Email = firstString(raw, "email")
	profile.EmailVerified = claimBoolOrOne(raw["verified"])
	profile.AvatarURL = firstString(raw, "pic_url")
}

func extractDropboxProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "account_id")
	if nameObj := nestedMap(raw, "name"); nameObj != nil {
		profile.DisplayName = firstString(nameObj, "display_name", "abbreviated_name")
	}
	profile.Email = firstString(raw, "email")
	profile.EmailVerified = claimBool(raw["email_verified"])
	profile.AvatarURL = firstString(raw, "profile_photo_url")
}

func extractInstagramProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "user_id", "id")
	if profile.Subject == "" {
		profile.Subject = fmtAnyID(raw["id"])
	}
	profile.DisplayName = firstString(raw, "name", "username")
	profile.AvatarURL = firstString(raw, "profile_picture_url")
}

func extractPinterestProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "id", "username")
	profile.DisplayName = firstString(raw, "business_name", "username")
	profile.AvatarURL = firstString(raw, "profile_image")
}

func extractBattlenetProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "sub")
	if profile.Subject == "" {
		profile.Subject = fmtAnyID(raw["id"])
	}
	profile.DisplayName = firstString(raw, "battletag")
}

func extractStackOverflowProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}

func extractAsanaProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}

func extractPatreonProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}

func extractUberProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "uuid", "rider_id")
	profile.DisplayName = joinName(firstString(raw, "first_name"), firstString(raw, "last_name"))
	profile.Email = firstString(raw, "email")
	profile.EmailVerified = claimBool(raw["email_verified"])
	profile.AvatarURL = firstString(raw, "picture")
}

func extractCoinbaseProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	data := nestedMap(raw, "data")
	if data == nil {
		data = raw
	}
	profile.Subject = firstString(data, "id")
	profile.DisplayName = firstString(data, "name", "username")
	profile.Email = firstString(data, "email")
	profile.EmailVerified = false
	profile.AvatarURL = firstString(data, "avatar_url")
}

func extractStravaProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = fmtAnyID(raw["id"])
	profile.DisplayName = joinName(firstString(raw, "firstname"), firstString(raw, "lastname"))
	if profile.DisplayName == "" {
		profile.DisplayName = firstString(raw, "username")
	}
	profile.AvatarURL = firstString(raw, "profile", "profile_medium")
}

func extractFitbitProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	u := nestedMap(raw, "user")
	if u == nil {
		u = raw
	}
	profile.Subject = firstString(u, "encodedId", "id")
	profile.DisplayName = firstString(u, "fullName", "displayName")
	profile.AvatarURL = firstString(u, "avatar150", "avatar")
}

func extractMailchimpProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}

func extractHerokuProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "id")
	profile.DisplayName = firstString(raw, "name", "email")
	profile.Email = firstString(raw, "email")
	profile.EmailVerified = claimBool(raw["verified"])
}

func extractPipedriveProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	data := nestedMap(raw, "data")
	if data == nil {
		data = raw
	}
	profile.Subject = fmtAnyID(data["id"])
	profile.DisplayName = firstString(data, "name")
	profile.Email = firstString(data, "email")
	profile.EmailVerified = false
	profile.AvatarURL = firstString(data, "icon_url")
}

func extractFoursquareProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}

func extractOpenStreetMapProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	u := nestedMap(raw, "user")
	if u == nil {
		u = raw
	}
	profile.Subject = fmtAnyID(u["id"])
	profile.DisplayName = firstString(u, "display_name")
	if img := nestedMap(u, "img"); img != nil {
		profile.AvatarURL = firstString(img, "href")
	}
}

func extractSplitwiseProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}

func extractBadgrProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	u := raw
	if res, ok := raw["result"].([]any); ok && len(res) > 0 {
		if m, ok := res[0].(map[string]any); ok {
			u = m
		}
	}
	profile.Subject = firstString(u, "entityId", "id")
	profile.DisplayName = joinName(firstString(u, "firstName"), firstString(u, "lastName"))
	if emails, ok := u["emails"].([]any); ok {
		profile.Email, profile.EmailVerified = selectBestEmail(emails, "email", "verified", "primary")
	}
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

	body, _, err := doHTTP(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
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

	body, _, err := doHTTP(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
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
