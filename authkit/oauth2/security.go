package oauth2

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/fastabc/fastkit/netx/ssrf"
)

const (
	defaultHTTPTimeout = 15 * time.Second
	maxResponseBytes   = 1 << 20 // 1 MiB
)

var (
	// ErrInvalidEndpointURL indicates an OAuth/OIDC URL failed strict HTTPS/loopback or SSRF checks.
	ErrInvalidEndpointURL = errors.New("oauth2: invalid or disallowed endpoint URL")
	// ErrSSRFBlocked indicates an outbound connection targeted a blocked private/link-local/rebinding IP.
	ErrSSRFBlocked = errors.New("oauth2: outbound request blocked by SSRF protection")
	// ErrRedirectBlocked indicates a provider endpoint attempted an HTTP redirect.
	ErrRedirectBlocked = errors.New("oauth2: provider HTTP redirect blocked")
)

func oauthSSRFPolicy(timeout time.Duration, allowPrivateIPs bool) ssrf.Policy {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	return ssrf.Policy{
		AllowLoopback:   true,
		AllowPrivateIPs: allowPrivateIPs,
		AllowPlainHTTP:  false,
		Timeout:         timeout,
		MaxIdleConns:    32,
		MaxRedirects:    0,
	}
}

// ValidateEndpointURL enforces strict HTTPS-or-loopback OAuth/OIDC URL validation
// and blocks non-loopback private, link-local, metadata, tunnel, reserved, and unspecified IP literals.
func ValidateEndpointURL(raw string) error {
	return ValidateEndpointURLWithOptions(raw, false)
}

// ValidateEndpointURLWithOptions validates an OAuth/OIDC URL with optional private-IP allowance.
func ValidateEndpointURLWithOptions(raw string, allowPrivateIPs bool) error {
	err := ssrf.ValidateURL(raw, oauthSSRFPolicy(defaultHTTPTimeout, allowPrivateIPs))
	if err == nil {
		return nil
	}
	if errors.Is(err, ssrf.ErrBlockedDestination) {
		return fmt.Errorf("%w: %w", ErrSSRFBlocked, err)
	}
	return fmt.Errorf("%w: %w", ErrInvalidEndpointURL, err)
}

// NewSafeHTTPClient constructs an *http.Client that blocks redirects and uses fastkit/netx/ssrf.
func NewSafeHTTPClient(timeout time.Duration, allowPrivateIPs bool) *http.Client {
	return ssrf.NewHTTPClient(oauthSSRFPolicy(timeout, allowPrivateIPs))
}

func doHTTP(client *http.Client, req *http.Request, allowPrivateIPs bool) ([]byte, int, error) {
	if req == nil || req.URL == nil {
		return nil, 0, ErrInvalidEndpointURL
	}
	if err := ValidateEndpointURLWithOptions(req.URL.String(), allowPrivateIPs); err != nil {
		return nil, 0, err
	}
	if client == nil {
		client = NewSafeHTTPClient(defaultHTTPTimeout, allowPrivateIPs)
	}
	guarded := *client
	guarded.CheckRedirect = func(*http.Request, []*http.Request) error {
		return ssrf.ErrRedirectBlocked
	}
	resp, err := guarded.Do(req)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
			_ = resp.Body.Close()
		}
		if errors.Is(err, ssrf.ErrRedirectBlocked) {
			return nil, status, fmt.Errorf("%w (HTTP %d): %w", ErrRedirectBlocked, status, err)
		}
		if errors.Is(err, ssrf.ErrBlockedDestination) {
			return nil, status, fmt.Errorf("%w: %w", ErrSSRFBlocked, err)
		}
		return nil, status, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, resp.StatusCode, fmt.Errorf("%w (HTTP %d)", ErrRedirectBlocked, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("oauth2: provider request failed (HTTP %d)", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(b) > maxResponseBytes {
		return nil, resp.StatusCode, errors.New("oauth2: provider response too large")
	}
	return b, resp.StatusCode, nil
}
