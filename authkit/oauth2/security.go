package oauth2

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/fastabc/fastkit/errx"
	"github.com/fastabc/fastkit/iox"
	"github.com/fastabc/fastkit/jsonx"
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
		return errx.SafeError(ErrSSRFBlocked.Error(), errors.Join(ErrSSRFBlocked, err))
	}
	return errx.SafeError(ErrInvalidEndpointURL.Error(), errors.Join(ErrInvalidEndpointURL, err))
}

// NewSafeHTTPClient constructs an *http.Client that blocks redirects and uses fastkit/netx/ssrf.
func NewSafeHTTPClient(timeout time.Duration, allowPrivateIPs bool) *http.Client {
	return ssrf.NewHTTPClient(oauthSSRFPolicy(timeout, allowPrivateIPs))
}

func safeRequestError(sentinel error, label string, cause error) error {
	return errx.SafeError(
		fmt.Sprintf("%s (%s): invalid request URL", sentinel.Error(), label),
		errors.Join(sentinel, cause),
	)
}

func safeHTTPStageError(sentinel error, label string, status int, err error) error {
	return errx.SafeError(
		fmt.Sprintf("%s (%s HTTP %d): %s", sentinel.Error(), label, status, err.Error()),
		errors.Join(sentinel, err),
	)
}

func decodeJSONStrict(body []byte, dst any) error {
	return jsonx.DecodeBytes(body, maxResponseBytes, dst, jsonx.Options{
		RequireObject: true,
		RejectNull:    true,
		DuplicateKeys: jsonx.StructFold,
	})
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
			return nil, status, errx.SafeError(
				fmt.Sprintf("%s (HTTP %d)", ErrRedirectBlocked.Error(), status),
				errors.Join(ErrRedirectBlocked, err),
			)
		}
		if errors.Is(err, ssrf.ErrBlockedDestination) {
			return nil, status, errx.SafeError(ErrSSRFBlocked.Error(), errors.Join(ErrSSRFBlocked, err))
		}
		if status > 0 {
			return nil, status, errx.SafeError(fmt.Sprintf("oauth2: provider request failed (HTTP %d)", status), err)
		}
		return nil, status, errx.SafeError("oauth2: provider request failed", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, resp.StatusCode, fmt.Errorf("%w (HTTP %d)", ErrRedirectBlocked, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("oauth2: provider request failed (HTTP %d)", resp.StatusCode)
	}
	b, err := iox.ReadAllMax(resp.Body, maxResponseBytes)
	if err != nil {
		if errors.Is(err, iox.ErrLimitExceeded) {
			return nil, resp.StatusCode, errors.New("oauth2: provider response too large")
		}
		return nil, resp.StatusCode, errx.SafeError(fmt.Sprintf("oauth2: provider response read failed (HTTP %d)", resp.StatusCode), err)
	}
	return b, resp.StatusCode, nil
}
