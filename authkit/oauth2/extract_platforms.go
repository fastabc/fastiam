package oauth2

import "context"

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
