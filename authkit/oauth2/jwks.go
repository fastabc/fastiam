package oauth2

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// ErrInvalidIDToken indicates an OIDC/Apple id_token failed signature or claim validation.
var ErrInvalidIDToken = errors.New("oauth2: invalid id_token")

type jwtHeader struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid"`
	Typ  string   `json:"typ"`
	Crit []string `json:"crit"`
}

type idTokenClaims struct {
	Issuer          string          `json:"iss"`
	Audience        json.RawMessage `json:"aud"`
	AuthorizedParty string          `json:"azp"`
	Expires         int64           `json:"exp"`
	NotBefore       int64           `json:"nbf"`
	Subject         string          `json:"sub"`
	Nonce           string          `json:"nonce"`
	Email           string          `json:"email"`
	EmailVerified   json.RawMessage `json:"email_verified"`
	Name            string          `json:"name"`
	Picture         string          `json:"picture"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type cachedJWKS struct {
	keys      []jwkKey
	fetchedAt time.Time
	expiresAt time.Time
}

// VerifyIDToken verifies an RS256, ES256, ES384, or EdDSA OIDC id_token against jwksURL
// using c's singleflight-coalesced TTL JWKS cache (with unknown-kid refresh cooldown).
func (c *Client) VerifyIDToken(
	ctx context.Context,
	jwksURL string,
	expectedIssuer string,
	expectedAudience string,
	expectedNonce string,
	rawJWT string,
) (ExternalProfile, error) {
	return c.verifyIDTokenCached(ctx, jwksURL, expectedIssuer, expectedAudience, expectedNonce, rawJWT, c.now())
}

// VerifyIDToken verifies an RS256, ES256, ES384, or EdDSA OIDC id_token against jwksURL
// using only the Go standard library and fastkit/netx/ssrf.
func VerifyIDToken(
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
	return verifyIDTokenWithPolicy(ctx, httpClient, jwksURL, expectedIssuer, expectedAudience, expectedNonce, rawJWT, now, allowPrivateIPs, false)
}

func verifyIDTokenWithPolicy(
	ctx context.Context,
	httpClient *http.Client,
	jwksURL string,
	expectedIssuer string,
	expectedAudience string,
	expectedNonce string,
	rawJWT string,
	now time.Time,
	allowPrivateIPs bool,
	allowLoopback bool,
) (ExternalProfile, error) {
	parts, hdr, sig, err := parseJWTEnvelope(expectedIssuer, expectedAudience, rawJWT)
	if err != nil {
		return ExternalProfile{}, err
	}
	keys, _, err := fetchJWKSKeys(ctx, httpClient, jwksURL, allowPrivateIPs, allowLoopback)
	if err != nil {
		return ExternalProfile{}, err
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !verifyWithKeySet(keys, hdr, signingInput, sig) {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	return validateIDTokenClaims(parts[1], expectedIssuer, expectedAudience, expectedNonce, now)
}

func (c *Client) verifyIDTokenCached(
	ctx context.Context,
	jwksURL string,
	expectedIssuer string,
	expectedAudience string,
	expectedNonce string,
	rawJWT string,
	now time.Time,
) (ExternalProfile, error) {
	parts, hdr, sig, err := parseJWTEnvelope(expectedIssuer, expectedAudience, rawJWT)
	if err != nil {
		return ExternalProfile{}, err
	}
	keys, fetchedAt, fromCache, err := c.getJWKSKeys(ctx, jwksURL, false)
	if err != nil {
		return ExternalProfile{}, err
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !verifyWithKeySet(keys, hdr, signingInput, sig) {
		// On signature failure with a cached keyset (e.g. rotated kid), allow a forced refresh
		// at most once per jwksRefreshCooldown so attackers cannot amplify outbound traffic.
		if fromCache && !now.UTC().Before(fetchedAt.Add(jwksRefreshCooldown)) {
			refreshed, _, _, rerr := c.getJWKSKeys(ctx, jwksURL, true)
			if rerr != nil || !verifyWithKeySet(refreshed, hdr, signingInput, sig) {
				return ExternalProfile{}, ErrInvalidIDToken
			}
		} else {
			return ExternalProfile{}, ErrInvalidIDToken
		}
	}
	return validateIDTokenClaims(parts[1], expectedIssuer, expectedAudience, expectedNonce, now)
}

func (c *Client) getJWKSKeys(ctx context.Context, jwksURL string, forceRefresh bool) ([]jwkKey, time.Time, bool, error) {
	now := c.now().UTC()
	if !forceRefresh {
		c.jwksMu.RLock()
		if entry, ok := c.jwksCache[jwksURL]; ok && now.Before(entry.expiresAt) {
			c.jwksMu.RUnlock()
			return entry.keys, entry.fetchedAt, true, nil
		}
		c.jwksMu.RUnlock()
	}
	entry, _, err := c.jwksFlight.Do(ctx, jwksURL, func(callCtx context.Context) (cachedJWKS, error) {
		keys, ttl, err := fetchJWKSKeys(callCtx, c.httpClient, jwksURL, c.allowPrivateIPs, c.allowLoopback)
		if err != nil {
			return cachedJWKS{}, err
		}
		fetched := c.now().UTC()
		res := cachedJWKS{keys: keys, fetchedAt: fetched, expiresAt: fetched.Add(ttl)}
		c.jwksMu.Lock()
		if ttl == 0 {
			delete(c.jwksCache, jwksURL)
		} else {
			if c.jwksCache == nil {
				c.jwksCache = make(map[string]cachedJWKS)
			}
			c.jwksCache[jwksURL] = res
		}
		c.jwksMu.Unlock()
		return res, nil
	})
	if err != nil {
		return nil, time.Time{}, false, err
	}
	return entry.keys, entry.fetchedAt, false, nil
}

func fetchJWKSKeys(ctx context.Context, httpClient *http.Client, jwksURL string, allowPrivateIPs, allowLoopback bool) ([]jwkKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, 0, safeRequestError(ErrInvalidIDToken, "jwks", err)
	}
	req.Header.Set("Accept", "application/json")
	jwksBody, _, hdrs, err := doHTTPWithHeaders(httpClient, req, allowPrivateIPs, allowLoopback)
	if err != nil {
		return nil, 0, err
	}
	var jwks struct {
		Keys []jwkKey `json:"keys"`
	}
	if err := decodeJSONStrict(jwksBody, &jwks); err != nil {
		return nil, 0, ErrInvalidIDToken
	}
	return jwks.Keys, cacheTTLFromHeaders(hdrs), nil
}

func parseJWTEnvelope(expectedIssuer, expectedAudience, rawJWT string) ([]string, jwtHeader, []byte, error) {
	if expectedAudience == "" || expectedIssuer == "" {
		return nil, jwtHeader{}, nil, fmt.Errorf("%w: expected issuer and audience are required", ErrInvalidIDToken)
	}
	parts := strings.Split(strings.TrimSpace(rawJWT), ".")
	if len(parts) != 3 {
		return nil, jwtHeader{}, nil, ErrInvalidIDToken
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, jwtHeader{}, nil, ErrInvalidIDToken
	}
	var hdr jwtHeader
	if err := decodeJSONStrict(headerBytes, &hdr); err != nil {
		return nil, jwtHeader{}, nil, ErrInvalidIDToken
	}
	if len(hdr.Crit) > 0 {
		return nil, jwtHeader{}, nil, ErrInvalidIDToken
	}
	if hdr.Typ != "" && !strings.EqualFold(hdr.Typ, "JWT") {
		return nil, jwtHeader{}, nil, ErrInvalidIDToken
	}
	switch hdr.Alg {
	case "RS256", "ES256", "ES384", "EdDSA":
	default:
		return nil, jwtHeader{}, nil, ErrInvalidIDToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return nil, jwtHeader{}, nil, ErrInvalidIDToken
	}
	return parts, hdr, sig, nil
}

func verifyWithKeySet(keys []jwkKey, hdr jwtHeader, signingInput, sig []byte) bool {
	for _, k := range keys {
		if hdr.Kid != "" {
			if k.Kid != hdr.Kid {
				continue
			}
		} else if len(keys) > 1 {
			continue
		}
		if (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != hdr.Alg) {
			continue
		}
		if verifyJWKSig(k, hdr.Alg, signingInput, sig) {
			return true
		}
	}
	return false
}

func validateIDTokenClaims(payloadSegment, expectedIssuer, expectedAudience, expectedNonce string, now time.Time) (ExternalProfile, error) {
	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadSegment)
	if err != nil {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	var claims idTokenClaims
	if err := decodeJSONStrict(payloadBytes, &claims); err != nil {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	matchedAud, multiAud := audienceMatches(claims.Audience, expectedAudience)
	if claims.Issuer != expectedIssuer || !matchedAud {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	if (multiAud || claims.AuthorizedParty != "") && claims.AuthorizedParty != expectedAudience {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	nowUnix := now.UTC().Unix()
	if claims.Expires <= nowUnix {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	if claims.NotBefore != 0 && claims.NotBefore > nowUnix+60 {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	if expectedNonce != "" {
		if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
			return ExternalProfile{}, ErrInvalidIDToken
		}
	}
	rawClaims, _ := decodeJSONObject(payloadBytes)
	return ExternalProfile{
		Issuer:        claims.Issuer,
		Subject:       strings.TrimSpace(claims.Subject),
		Email:         strings.ToLower(strings.TrimSpace(claims.Email)),
		EmailVerified: claimBool(rawClaims["email_verified"]),
		DisplayName:   strings.TrimSpace(claims.Name),
		AvatarURL:     sanitizeAvatarURL(claims.Picture),
		RawClaims:     rawClaims,
	}, nil
}

func verifyJWKSig(k jwkKey, alg string, signingInput, sig []byte) bool {
	switch alg {
	case "RS256":
		if k.Kty != "RSA" {
			return false
		}
		pub, ok := parseRSAPublicJWK(k.N, k.E)
		if !ok {
			return false
		}
		d := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig) == nil
	case "ES256":
		if k.Kty != "EC" || k.Crv != "P-256" || len(sig) != 64 {
			return false
		}
		pub, ok := parseECPublicJWK(elliptic.P256(), k.X, k.Y, 32)
		if !ok {
			return false
		}
		d := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(pub, d[:], r, s)
	case "ES384":
		if k.Kty != "EC" || k.Crv != "P-384" || len(sig) != 96 {
			return false
		}
		pub, ok := parseECPublicJWK(elliptic.P384(), k.X, k.Y, 48)
		if !ok {
			return false
		}
		d := sha512.Sum384(signingInput)
		r := new(big.Int).SetBytes(sig[:48])
		s := new(big.Int).SetBytes(sig[48:])
		return ecdsa.Verify(pub, d[:], r, s)
	case "EdDSA":
		if k.Kty != "OKP" || k.Crv != "Ed25519" || len(sig) != ed25519.SignatureSize {
			return false
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return false
		}
		return ed25519.Verify(ed25519.PublicKey(x), signingInput, sig)
	default:
		return false
	}
}

func parseECPublicJWK(curve elliptic.Curve, xEnc, yEnc string, coordLen int) (*ecdsa.PublicKey, bool) {
	xb, err := base64.RawURLEncoding.DecodeString(xEnc)
	if err != nil || len(xb) != coordLen {
		return nil, false
	}
	yb, err := base64.RawURLEncoding.DecodeString(yEnc)
	if err != nil || len(yb) != coordLen {
		return nil, false
	}
	x := new(big.Int).SetBytes(xb)
	y := new(big.Int).SetBytes(yb)
	if !curve.IsOnCurve(x, y) {
		return nil, false
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, true
}

func parseRSAPublicJWK(nEnc, eEnc string) (*rsa.PublicKey, bool) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nEnc)
	if err != nil || len(nBytes) < 256 || len(nBytes) > 1024 {
		return nil, false
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eEnc)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, false
	}
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() {
		return nil, false
	}
	eVal := int(eBig.Int64())
	if eVal < 65537 || eVal%2 == 0 {
		return nil, false
	}
	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: eVal,
	}
	if pub.N.BitLen() < 2048 {
		return nil, false
	}
	return pub, true
}

func audienceMatches(raw json.RawMessage, expected string) (matched bool, multi bool) {
	if len(raw) == 0 || expected == "" {
		return false, false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == expected, false
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		for _, aud := range list {
			if aud == expected {
				return true, len(list) > 1
			}
		}
	}
	return false, false
}
