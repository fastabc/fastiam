package oauth2

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastkit/errx"
	"github.com/fastabc/fastkit/iox"
	"github.com/fastabc/fastkit/jsonx"
	"github.com/fastabc/fastkit/netx/ssrf"
)

const (
	defaultHTTPTimeout = 15 * time.Second
	maxResponseBytes   = 1 << 20 // 1 MiB

	maxMetadataCacheTTL = 1 * time.Hour
	defaultMetadataTTL  = 10 * time.Minute
	jwksRefreshCooldown = 10 * time.Second
)

var (
	// ErrInvalidEndpointURL indicates an OAuth/OIDC URL failed strict HTTPS/loopback or SSRF checks.
	ErrInvalidEndpointURL = errors.New("oauth2: invalid or disallowed endpoint URL")
	// ErrSSRFBlocked indicates an outbound connection targeted a blocked private/link-local/rebinding IP.
	ErrSSRFBlocked = errors.New("oauth2: outbound request blocked by SSRF protection")
	// ErrRedirectBlocked indicates a provider endpoint attempted an HTTP redirect.
	ErrRedirectBlocked = errors.New("oauth2: provider HTTP redirect blocked")
)

// URLPolicyOption configures endpoint URL and outbound HTTP SSRF validation.
type URLPolicyOption func(*urlPolicyConfig)

type urlPolicyConfig struct {
	allowPrivateIPs bool
	allowLoopback   bool
}

// WithURLAllowPrivateIPs permits RFC1918/ULA private IP addresses for internal corporate IdPs.
func WithURLAllowPrivateIPs(allow bool) URLPolicyOption {
	return func(c *urlPolicyConfig) { c.allowPrivateIPs = allow }
}

// WithURLAllowLoopback permits loopback endpoints (http(s)://127.0.0.1, localhost, [::1]) for local development or testing.
func WithURLAllowLoopback(allow bool) URLPolicyOption {
	return func(c *urlPolicyConfig) { c.allowLoopback = allow }
}

func resolveURLPolicyConfig(opts ...URLPolicyOption) urlPolicyConfig {
	var cfg urlPolicyConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

func outboundSSRFPolicy(timeout time.Duration, allowPrivateIPs, allowLoopback bool) ssrf.Policy {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	return ssrf.Policy{
		AllowLoopback:          allowLoopback,
		AllowPrivateIPs:        allowPrivateIPs,
		AllowPlainHTTP:         false,
		Timeout:                timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           32,
		MaxRedirects:           0,
	}
}

func redirectSSRFPolicy(allowPrivateIPs bool) ssrf.Policy {
	// Browser redirect_uri follows RFC 8252 and permits loopback callback addresses.
	return ssrf.Policy{
		AllowLoopback:   true,
		AllowPrivateIPs: allowPrivateIPs,
		AllowPlainHTTP:  false,
		Timeout:         defaultHTTPTimeout,
	}
}

// ValidateEndpointURL enforces strict HTTPS and SSRF checks for outbound OAuth/OIDC provider endpoints.
// Loopback and private IP destinations are blocked by default unless explicitly permitted via options.
func ValidateEndpointURL(raw string, opts ...URLPolicyOption) error {
	cfg := resolveURLPolicyConfig(opts...)
	return validateOutboundURL(raw, cfg.allowPrivateIPs, cfg.allowLoopback)
}

func validateOutboundURL(raw string, allowPrivateIPs, allowLoopback bool) error {
	err := ssrf.ValidateURL(raw, outboundSSRFPolicy(defaultHTTPTimeout, allowPrivateIPs, allowLoopback))
	if err == nil {
		return nil
	}
	if errors.Is(err, ssrf.ErrBlockedDestination) {
		return errx.SafeError(ErrSSRFBlocked.Error(), errors.Join(ErrSSRFBlocked, err))
	}
	return errx.SafeError(ErrInvalidEndpointURL.Error(), errors.Join(ErrInvalidEndpointURL, err))
}

// ValidateRedirectURL validates a browser redirect_uri following RFC 8252 (HTTPS or loopback).
func ValidateRedirectURL(raw string, opts ...URLPolicyOption) error {
	cfg := resolveURLPolicyConfig(opts...)
	err := ssrf.ValidateURL(raw, redirectSSRFPolicy(cfg.allowPrivateIPs))
	if err == nil {
		return nil
	}
	if errors.Is(err, ssrf.ErrBlockedDestination) {
		return errx.SafeError(ErrSSRFBlocked.Error(), errors.Join(ErrSSRFBlocked, err))
	}
	return errx.SafeError(ErrInvalidEndpointURL.Error(), errors.Join(ErrInvalidEndpointURL, err))
}

// NewSafeHTTPClient constructs an *http.Client that blocks redirects and uses fastkit/netx/ssrf.
func NewSafeHTTPClient(timeout time.Duration, allowPrivateIPs bool, opts ...URLPolicyOption) *http.Client {
	cfg := resolveURLPolicyConfig(opts...)
	return ssrf.NewHTTPClient(outboundSSRFPolicy(timeout, allowPrivateIPs || cfg.allowPrivateIPs, cfg.allowLoopback))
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

func cacheTTLFromHeaders(h http.Header) time.Duration {
	// A provider can request a lifetime shorter than our default, or forbid
	// reuse entirely. Inspect every field line before deciding the lifetime.
	ttl := maxMetadataCacheTTL
	hasMaxAge := false
	for _, line := range h.Values("Cache-Control") {
		for part := range strings.SplitSeq(line, ",") {
			key, val, _ := strings.Cut(part, "=")
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "no-store", "no-cache":
				return 0
			case "max-age":
				v := strings.Trim(strings.TrimSpace(val), `"`)
				secs, err := strconv.ParseUint(v, 10, 64)
				if err != nil && !errors.Is(err, strconv.ErrRange) {
					continue
				}
				hasMaxAge = true
				// Clamp in seconds first, avoiding time.Duration overflow.
				if secs < uint64(ttl/time.Second) {
					ttl = time.Duration(secs) * time.Second
				}
			}
		}
	}
	if hasMaxAge {
		return ttl
	}
	return defaultMetadataTTL
}

func doHTTP(client *http.Client, req *http.Request, allowPrivateIPs, allowLoopback bool) ([]byte, int, error) {
	body, status, _, err := doHTTPWithHeaders(client, req, allowPrivateIPs, allowLoopback)
	return body, status, err
}

func doHTTPWithHeaders(client *http.Client, req *http.Request, allowPrivateIPs, allowLoopback bool) ([]byte, int, http.Header, error) {
	if req == nil || req.URL == nil {
		return nil, 0, nil, ErrInvalidEndpointURL
	}
	if err := validateOutboundURL(req.URL.String(), allowPrivateIPs, allowLoopback); err != nil {
		return nil, 0, nil, err
	}
	if client == nil {
		client = ssrf.NewHTTPClient(outboundSSRFPolicy(defaultHTTPTimeout, allowPrivateIPs, allowLoopback))
		defer client.CloseIdleConnections()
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
			return nil, status, nil, errx.SafeError(
				fmt.Sprintf("%s (HTTP %d)", ErrRedirectBlocked.Error(), status),
				errors.Join(ErrRedirectBlocked, err),
			)
		}
		if errors.Is(err, ssrf.ErrBlockedDestination) {
			return nil, status, nil, errx.SafeError(ErrSSRFBlocked.Error(), errors.Join(ErrSSRFBlocked, err))
		}
		if status > 0 {
			return nil, status, nil, errx.SafeError(fmt.Sprintf("oauth2: provider request failed (HTTP %d)", status), err)
		}
		return nil, status, nil, errx.SafeError("oauth2: provider request failed", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, resp.StatusCode, resp.Header, fmt.Errorf("%w (HTTP %d)", ErrRedirectBlocked, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, resp.Header, fmt.Errorf("oauth2: provider request failed (HTTP %d)", resp.StatusCode)
	}
	b, err := iox.ReadAllMax(resp.Body, maxResponseBytes)
	if err != nil {
		if errors.Is(err, iox.ErrLimitExceeded) {
			return nil, resp.StatusCode, resp.Header, errors.New("oauth2: provider response too large")
		}
		return nil, resp.StatusCode, resp.Header, errx.SafeError(fmt.Sprintf("oauth2: provider response read failed (HTTP %d)", resp.StatusCode), err)
	}
	return b, resp.StatusCode, resp.Header, nil
}
