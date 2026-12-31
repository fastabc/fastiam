package oauth2

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fastabc/fastkit/errx"
)

// OIDCDiscovery holds the validated OpenID Connect provider metadata document.
type OIDCDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

const maxMetadataCacheEntries = 256

func pruneMetadataCache[V any](m map[string]V, now time.Time, expiresAt func(V) time.Time) {
	if len(m) < maxMetadataCacheEntries {
		return
	}
	for k, v := range m {
		if !now.Before(expiresAt(v)) {
			delete(m, k)
		}
	}
	for len(m) >= maxMetadataCacheEntries {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, v := range m {
			t := expiresAt(v)
			if first || t.Before(oldestTime) {
				oldestKey, oldestTime, first = k, t, false
			}
		}
		delete(m, oldestKey)
	}
}

type cachedDiscovery struct {
	doc       OIDCDiscovery
	expiresAt time.Time
}

// DiscoverOIDC fetches and validates `<issuer>/.well-known/openid-configuration` via fastkit/netx/ssrf,
// coalescing concurrent requests and respecting provider cache lifetimes up to one hour.
func (c *Client) DiscoverOIDC(ctx context.Context, issuerURL string) (OIDCDiscovery, error) {
	rawIss := strings.TrimSpace(issuerURL)
	if u, err := url.Parse(rawIss); err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return OIDCDiscovery{}, ErrInvalidEndpointURL
	}
	iss := strings.TrimRight(rawIss, "/")
	if err := validateOutboundURL(iss, c.allowPrivateIPs, c.allowLoopback); err != nil {
		return OIDCDiscovery{}, err
	}

	now := c.now().UTC()
	c.discoveryMu.RLock()
	if entry, ok := c.discoveryCache[rawIss]; ok && now.Before(entry.expiresAt) {
		c.discoveryMu.RUnlock()
		return entry.doc, nil
	}
	c.discoveryMu.RUnlock()

	doc, _, err := c.discoveryFlight.Do(ctx, rawIss, func(callCtx context.Context) (OIDCDiscovery, error) {
		metaURL := iss + "/.well-known/openid-configuration"
		req, err := http.NewRequestWithContext(callCtx, http.MethodGet, metaURL, nil)
		if err != nil {
			return OIDCDiscovery{}, safeRequestError(ErrInvalidEndpointURL, "oidc discovery", err)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", userAgent)
		body, _, hdrs, err := doHTTPWithHeaders(c.httpClient, req, c.allowPrivateIPs, c.allowLoopback)
		if err != nil {
			return OIDCDiscovery{}, fmt.Errorf("oauth2: oidc discovery failed: %w", err)
		}
		var doc OIDCDiscovery
		if err := decodeJSONStrict(body, &doc); err != nil {
			return OIDCDiscovery{}, fmt.Errorf("oauth2: invalid oidc discovery document: %w", err)
		}
		// OpenID Connect Discovery 1.0 §4.3 requires exact issuer string equality.
		if doc.Issuer != rawIss {
			return OIDCDiscovery{}, fmt.Errorf("%w: discovery issuer mismatch", ErrInvalidProviderConfig)
		}
		// FastIAM uses the authorization code flow. Discovery alone is not a
		// successful connection check if that flow cannot authorize, exchange or
		// verify tokens. UserInfo is optional.
		if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
			return OIDCDiscovery{}, fmt.Errorf("%w: discovery requires authorization_endpoint, token_endpoint and jwks_uri", ErrInvalidProviderConfig)
		}
		for _, ep := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.UserInfoEndpoint, doc.JWKSURI} {
			if ep != "" {
				if err := validateOutboundURL(ep, c.allowPrivateIPs, c.allowLoopback); err != nil {
					return OIDCDiscovery{}, errx.SafeError(
						fmt.Sprintf("%s: invalid discovery endpoint", ErrInvalidProviderConfig.Error()),
						errors.Join(ErrInvalidProviderConfig, err),
					)
				}
			}
		}
		ttl := cacheTTLFromHeaders(hdrs)
		c.discoveryMu.Lock()
		if ttl == 0 {
			delete(c.discoveryCache, rawIss)
		} else {
			if c.discoveryCache == nil {
				c.discoveryCache = make(map[string]cachedDiscovery)
			}
			exp := c.now().UTC()
			pruneMetadataCache(c.discoveryCache, exp, func(v cachedDiscovery) time.Time { return v.expiresAt })
			c.discoveryCache[rawIss] = cachedDiscovery{doc: doc, expiresAt: exp.Add(ttl)}
		}
		c.discoveryMu.Unlock()
		return doc, nil
	})
	return doc, err
}
