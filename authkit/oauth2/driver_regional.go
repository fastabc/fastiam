package oauth2

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

type vkDriver struct{}

func (vkDriver) BuildAuthURL(_ *Client, p *Provider, params AuthURLParams) (string, error) {
	return buildStandardAuthURL(p, params, nil)
}

func (vkDriver) ExchangeCode(c *Client, ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	return c.exchangeStandard(ctx, p, strings.TrimSpace(params.Code), strings.TrimSpace(params.RedirectURI), strings.TrimSpace(params.CodeVerifier))
}

func (vkDriver) FetchProfile(c *Client, ctx context.Context, p *Provider, token TokenResponse, _ FetchProfileOptions) (ExternalProfile, error) {
	if strings.TrimSpace(token.AccessToken) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: vk access_token is required", ErrUserInfoFailed)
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
		return ExternalProfile{}, fmt.Errorf("%w: invalid vk userinfo JSON: %w", ErrUserInfoFailed, err)
	}
	if _, hasErr := raw["error"]; hasErr {
		return ExternalProfile{}, fmt.Errorf("%w: vk API error", ErrUserInfoFailed)
	}
	profile := ExternalProfile{Issuer: p.issuer, RawClaims: raw}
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
	return profile, nil
}

type odnoklassnikiDriver struct{}

func (odnoklassnikiDriver) BuildAuthURL(_ *Client, p *Provider, params AuthURLParams) (string, error) {
	return buildStandardAuthURL(p, params, nil)
}

func (odnoklassnikiDriver) ExchangeCode(c *Client, ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	return c.exchangeStandard(ctx, p, strings.TrimSpace(params.Code), strings.TrimSpace(params.RedirectURI), strings.TrimSpace(params.CodeVerifier))
}

func (odnoklassnikiDriver) FetchProfile(c *Client, ctx context.Context, p *Provider, token TokenResponse, _ FetchProfileOptions) (ExternalProfile, error) {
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

	body, status, err := doHTTP(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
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

func extractLineProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = firstString(raw, "userId", "sub")
	profile.DisplayName = firstString(raw, "displayName", "name")
	profile.Email = firstString(raw, "email")
	profile.AvatarURL = firstString(raw, "pictureUrl", "picture")
}

func extractKakaoProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}

func extractNaverProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	resp := nestedMap(raw, "response")
	if resp == nil {
		resp = raw
	}
	profile.Subject = firstString(resp, "id")
	profile.DisplayName = firstString(resp, "name", "nickname")
	profile.Email = firstString(resp, "email")
	profile.EmailVerified = false
	profile.AvatarURL = firstString(resp, "profile_image")
}

func extractYandexProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
	profile.Subject = fmtAnyID(raw["id"])
	profile.DisplayName = firstString(raw, "display_name", "real_name", "login")
	profile.Email = firstString(raw, "default_email")
	profile.EmailVerified = false
	if avID := firstString(raw, "default_avatar_id"); avID != "" && !claimBool(raw["is_avatar_empty"]) {
		if escaped, ok := escapePathSegments(avID); ok {
			profile.AvatarURL = fmt.Sprintf("https://avatars.yandex.net/get-yapic/%s/islands-200", escaped)
		}
	}
}

func extractMailruProfile(_ context.Context, _ *Client, _ *Provider, _ TokenResponse, raw map[string]any, profile *ExternalProfile) {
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
}
