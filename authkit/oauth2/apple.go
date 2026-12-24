package oauth2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AppleCallbackPayload holds parsed fields from Apple's response_mode=form_post callback.
type AppleCallbackPayload struct {
	Code             string `json:"code"`
	State            string `json:"state"`
	IDToken          string `json:"id_token,omitempty"`
	UserJSON         string `json:"user,omitempty"`
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// AppleUser represents Apple's first-login `user` JSON payload sent in form_post callbacks.
type AppleUser struct {
	Name struct {
		FirstName string `json:"firstName"`
		LastName  string `json:"lastName"`
	} `json:"name"`
	Email string `json:"email,omitempty"`
}

// DisplayName combines Apple's firstName and lastName cleanly.
func (u AppleUser) DisplayName() string {
	return strings.TrimSpace(strings.TrimSpace(u.Name.FirstName) + " " + strings.TrimSpace(u.Name.LastName))
}

// ParseAppleFormPost extracts fields from an Apple form_post callback body.
func ParseAppleFormPost(values url.Values) (AppleCallbackPayload, error) {
	payload := AppleCallbackPayload{
		Code:             strings.TrimSpace(values.Get("code")),
		State:            strings.TrimSpace(values.Get("state")),
		IDToken:          strings.TrimSpace(values.Get("id_token")),
		UserJSON:         strings.TrimSpace(values.Get("user")),
		Error:            strings.TrimSpace(values.Get("error")),
		ErrorDescription: strings.TrimSpace(values.Get("error_description")),
	}
	if payload.Error != "" {
		return payload, errors.New("oauth2: apple callback rejected")
	}
	if payload.Code == "" && payload.IDToken == "" {
		return payload, errors.New("oauth2: apple callback missing code and id_token")
	}
	return payload, nil
}

// ParseAppleUserJSON parses Apple's optional first-sign-in `user` JSON form parameter.
func ParseAppleUserJSON(raw string) (AppleUser, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return AppleUser{}, nil
	}
	var user AppleUser
	if err := decodeJSONStrict([]byte(raw), &user); err != nil {
		return AppleUser{}, fmt.Errorf("oauth2: invalid apple user JSON: %w", err)
	}
	return user, nil
}

// VerifyAppleIDToken verifies an RS256 Apple id_token against the pinned JWKS endpoint.
func VerifyAppleIDToken(
	ctx context.Context,
	httpClient *http.Client,
	jwksURL string,
	expectedIssuer string,
	expectedAudience string,
	expectedNonce string,
	rawJWT string,
	now time.Time,
	allowPrivateIPs bool,
) (ExternalProfile, error) {
	if expectedIssuer == "" {
		expectedIssuer = "https://appleid.apple.com"
	}
	return VerifyIDToken(ctx, httpClient, jwksURL, expectedIssuer, expectedAudience, expectedNonce, rawJWT, now, allowPrivateIPs)
}
