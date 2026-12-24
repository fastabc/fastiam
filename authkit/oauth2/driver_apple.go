package oauth2

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

type appleDriver struct{}

func (appleDriver) BuildAuthURL(_ *Client, p *Provider, params AuthURLParams) (string, error) {
	return buildStandardAuthURL(p, params, func(q url.Values) {
		q.Set("response_mode", "form_post")
	})
}

func (appleDriver) ExchangeCode(c *Client, ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	tok, err := c.exchangeStandard(ctx, p, strings.TrimSpace(params.Code), strings.TrimSpace(params.RedirectURI), strings.TrimSpace(params.CodeVerifier))
	if err != nil {
		return TokenResponse{}, err
	}
	if strings.TrimSpace(tok.IDToken) == "" {
		return TokenResponse{}, fmt.Errorf("%w: apple id_token missing", ErrTokenExchangeFailed)
	}
	return tok, nil
}

func (appleDriver) FetchProfile(c *Client, ctx context.Context, p *Provider, token TokenResponse, opts FetchProfileOptions) (ExternalProfile, error) {
	profile, err := c.fetchIDTokenProfile(ctx, p, token, opts)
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

type azureADB2CDriver struct{}

func (azureADB2CDriver) BuildAuthURL(_ *Client, p *Provider, params AuthURLParams) (string, error) {
	return buildStandardAuthURL(p, params, nil)
}

func (azureADB2CDriver) ExchangeCode(c *Client, ctx context.Context, p *Provider, params ExchangeParams) (TokenResponse, error) {
	return c.exchangeStandard(ctx, p, strings.TrimSpace(params.Code), strings.TrimSpace(params.RedirectURI), strings.TrimSpace(params.CodeVerifier))
}

func (azureADB2CDriver) FetchProfile(c *Client, ctx context.Context, p *Provider, token TokenResponse, opts FetchProfileOptions) (ExternalProfile, error) {
	if p.userInfoURL == "" {
		return c.fetchIDTokenProfile(ctx, p, token, opts)
	}
	return c.fetchStandardProfile(ctx, p, token)
}

func (c *Client) fetchIDTokenProfile(ctx context.Context, p *Provider, token TokenResponse, opts FetchProfileOptions) (ExternalProfile, error) {
	if strings.TrimSpace(token.IDToken) == "" {
		return ExternalProfile{}, fmt.Errorf("%w: %s id_token is required", ErrInvalidIDToken, p.kind)
	}
	profile, err := c.VerifyIDToken(ctx, p.jwksURL, p.issuer, p.clientID, strings.TrimSpace(opts.Nonce), token.IDToken)
	if err != nil {
		return ExternalProfile{}, err
	}
	// Azure AD B2C commonly places the user's email inside an `emails` string array claim.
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
