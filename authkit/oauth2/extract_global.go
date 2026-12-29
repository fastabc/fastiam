package oauth2

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/fastabc/fastkit/jsonx"
)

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
