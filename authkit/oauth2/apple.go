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
	"net/url"
	"strings"
	"time"

	"github.com/fastabc/fastkit/errx"
)

// ErrInvalidIDToken indicates an OIDC/Apple id_token failed signature or claim validation.
var ErrInvalidIDToken = errors.New("oauth2: invalid id_token")

// OIDCDiscovery holds the validated OpenID Connect provider metadata document.
type OIDCDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// DiscoverOIDC fetches and validates `<issuer>/.well-known/openid-configuration` via fastkit/netx/ssrf.
func (c *Client) DiscoverOIDC(ctx context.Context, issuerURL string) (OIDCDiscovery, error) {
	iss := strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	if err := ValidateEndpointURLWithOptions(iss, c.allowPrivateIPs); err != nil {
		return OIDCDiscovery{}, err
	}
	metaURL := iss + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
	if err != nil {
		return OIDCDiscovery{}, safeRequestError(ErrInvalidEndpointURL, "oidc discovery", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	body, _, err := doHTTP(c.httpClient, req, c.allowPrivateIPs)
	if err != nil {
		return OIDCDiscovery{}, fmt.Errorf("oauth2: oidc discovery failed: %w", err)
	}
	var doc OIDCDiscovery
	if err := decodeJSONStrict(body, &doc); err != nil {
		return OIDCDiscovery{}, fmt.Errorf("oauth2: invalid oidc discovery document: %w", err)
	}
	docIss := strings.TrimRight(strings.TrimSpace(doc.Issuer), "/")
	if docIss != iss {
		return OIDCDiscovery{}, fmt.Errorf("%w: discovery issuer mismatch", ErrInvalidProviderConfig)
	}
	for _, ep := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.UserInfoEndpoint, doc.JWKSURI} {
		if ep != "" {
			if err := ValidateEndpointURLWithOptions(ep, c.allowPrivateIPs); err != nil {
				return OIDCDiscovery{}, errx.SafeError(
					fmt.Sprintf("%s: invalid discovery endpoint", ErrInvalidProviderConfig.Error()),
					errors.Join(ErrInvalidProviderConfig, err),
				)
			}
		}
	}
	return doc, nil
}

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

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type idTokenClaims struct {
	Issuer        string          `json:"iss"`
	Audience      json.RawMessage `json:"aud"`
	Expires       int64           `json:"exp"`
	NotBefore     int64           `json:"nbf"`
	Subject       string          `json:"sub"`
	Nonce         string          `json:"nonce"`
	Email         string          `json:"email"`
	EmailVerified json.RawMessage `json:"email_verified"`
	Name          string          `json:"name"`
	Picture       string          `json:"picture"`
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
	if expectedAudience == "" || expectedIssuer == "" {
		return ExternalProfile{}, fmt.Errorf("%w: expected issuer and audience are required", ErrInvalidIDToken)
	}
	parts := strings.Split(strings.TrimSpace(rawJWT), ".")
	if len(parts) != 3 {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	var hdr jwtHeader
	if err := decodeJSONStrict(headerBytes, &hdr); err != nil || hdr.Kid == "" {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	switch hdr.Alg {
	case "RS256", "ES256", "ES384", "EdDSA":
	default:
		return ExternalProfile{}, ErrInvalidIDToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return ExternalProfile{}, ErrInvalidIDToken
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return ExternalProfile{}, safeRequestError(ErrInvalidIDToken, "jwks", err)
	}
	req.Header.Set("Accept", "application/json")
	jwksBody, _, err := doHTTP(httpClient, req, allowPrivateIPs)
	if err != nil {
		return ExternalProfile{}, err
	}
	var jwks struct {
		Keys []jwkKey `json:"keys"`
	}
	if err := decodeJSONStrict(jwksBody, &jwks); err != nil {
		return ExternalProfile{}, ErrInvalidIDToken
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	verified := false
	for _, k := range jwks.Keys {
		if k.Kid != hdr.Kid || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != hdr.Alg) {
			continue
		}
		if verifyJWKSig(k, hdr.Alg, signingInput, sig) {
			verified = true
			break
		}
		return ExternalProfile{}, ErrInvalidIDToken
	}
	if !verified {
		return ExternalProfile{}, ErrInvalidIDToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	var claims idTokenClaims
	if err := decodeJSONStrict(payloadBytes, &claims); err != nil {
		return ExternalProfile{}, ErrInvalidIDToken
	}
	if claims.Issuer != expectedIssuer || !audienceMatches(claims.Audience, expectedAudience) {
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
		EmailVerified: parseFlexibleBool(claims.EmailVerified),
		DisplayName:   strings.TrimSpace(claims.Name),
		AvatarURL:     strings.TrimSpace(claims.Picture),
		RawClaims:     rawClaims,
	}, nil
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

func audienceMatches(raw json.RawMessage, expected string) bool {
	if len(raw) == 0 || expected == "" {
		return false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == expected
	}
	var multi []string
	if err := json.Unmarshal(raw, &multi); err == nil {
		for _, aud := range multi {
			if aud == expected {
				return true
			}
		}
	}
	return false
}

func parseFlexibleBool(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s == "true" || s == `"true"`
}
