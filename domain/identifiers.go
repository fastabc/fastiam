package domain

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const maxSPIFFEURIBytes = 512

var (
	ErrInvalidPermissionCode      = errors.New("domain: invalid permission code")
	ErrInvalidPermissionRule      = errors.New("domain: invalid permission rule")
	ErrInvalidSPIFFEURI           = errors.New("domain: invalid SPIFFE URI")
	ErrEmptyBusinessBoundary      = errors.New("domain: non-system realm requires a non-empty permission boundary")
	ErrPlatformReservedPermission = errors.New("domain: non-system realm cannot include platform-reserved permission")
	ErrInvalidBusinessBoundary    = errors.New("domain: invalid business boundary")

	platformReservedPrefixes = [...]string{
		"iam:",
		"realm:",
		"scope:",
		"system:",
		"audit:",
		"client:",
		"idp:",
	}

	moduleIDPattern         = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
	permissionCodePattern   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}:[a-z][a-z0-9_-]{0,31}\.[a-z][a-z0-9_-]{0,31}$`)
	permissionRulePattern   = regexp.MustCompile(`^(\*|[a-z][a-z0-9_-]{0,31}:(\*|[a-z][a-z0-9_-]{0,31}\.(\*|[a-z][a-z0-9_-]{0,31})))$`)
	reservedResourcePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}:[a-z][a-z0-9_-]{0,31}\.$`)
	spiffeDomainPattern     = regexp.MustCompile(`^[a-z0-9._-]{1,255}$`)
)

// PlatformReservedPrefixes returns a fresh copy of the permission namespaces reserved
// strictly for the built-in system realm.
func PlatformReservedPrefixes() []string {
	out := make([]string, len(platformReservedPrefixes))
	copy(out, platformReservedPrefixes[:])
	return out
}

// ValidateModuleID reports whether id matches the canonical module identifier syntax.
func ValidateModuleID(id string) bool {
	return moduleIDPattern.MatchString(id)
}

// ValidatePermissionCode validates a concrete canonical permission code ("module:resource.action").
func ValidatePermissionCode(code string) error {
	if !permissionCodePattern.MatchString(code) {
		return fmt.Errorf("%w: %q", ErrInvalidPermissionCode, code)
	}
	return nil
}

// ValidatePermissionRule validates a permission rule pattern supporting "*", "module:*",
// "module:resource.*", or concrete "module:resource.action".
func ValidatePermissionRule(pattern string) error {
	if !permissionRulePattern.MatchString(pattern) {
		return fmt.Errorf("%w: %q", ErrInvalidPermissionRule, pattern)
	}
	return nil
}

// ValidateSPIFFEURI strictly validates a SPIFFE workload URI.
func ValidateSPIFFEURI(raw string) error {
	if raw == "" || len(raw) > maxSPIFFEURIBytes || strings.ContainsAny(raw, " \t\r\n\\%") {
		return ErrInvalidSPIFFEURI
	}
	if !strings.HasPrefix(raw, "spiffe://") {
		return ErrInvalidSPIFFEURI
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "spiffe" || u.Opaque != "" || u.User != nil || u.Port() != "" ||
		!spiffeDomainPattern.MatchString(u.Host) || u.Host == "." || u.Host == ".." ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return ErrInvalidSPIFFEURI
	}
	if !strings.HasPrefix(u.Path, "/") || len(u.Path) < 2 || strings.Contains(u.Path, "//") {
		return ErrInvalidSPIFFEURI
	}
	for _, seg := range strings.Split(strings.TrimPrefix(u.Path, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ErrInvalidSPIFFEURI
		}
	}
	return nil
}

// NormalizePlatformReservedResourcePrefix validates and normalizes a module-owned
// resource prefix formatted as "<module>:<resource>.".
func NormalizePlatformReservedResourcePrefix(prefix string) (string, bool) {
	p := strings.ToLower(strings.TrimSpace(prefix))
	if !reservedResourcePattern.MatchString(p) {
		return "", false
	}
	return p, true
}

// IsPlatformReserved reports case-insensitively whether a permission pattern touches
// built-in system-only platform namespaces or the global wildcard "*".
func IsPlatformReserved(pattern string) bool {
	return IsPlatformReservedWith(pattern, nil)
}

func patternTouchesPrefix(pattern, prefix string) bool {
	if strings.HasPrefix(pattern, prefix) {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		bare := strings.TrimSuffix(pattern, "*")
		return bare == "" || strings.HasPrefix(prefix, bare)
	}
	return false
}

// IsPlatformReservedWith reports case-insensitively whether a permission pattern touches
// built-in system-only namespaces, global wildcard "*", or any extra module-declared
// resource prefix (formatted as "<module>:<resource>.").
func IsPlatformReservedWith(pattern string, extraResourcePrefixes []string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || p == "*" || strings.HasPrefix(p, "*:") {
		return true
	}
	for _, raw := range extraResourcePrefixes {
		if prefix, ok := NormalizePlatformReservedResourcePrefix(raw); ok && patternTouchesPrefix(p, prefix) {
			return true
		}
	}
	for _, prefix := range platformReservedPrefixes {
		if patternTouchesPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// ValidateBusinessBoundary enforces that a non-system Realm's permission boundary is non-empty,
// contains only valid permission rules, and never grants "*" or built-in platform-reserved namespaces.
func ValidateBusinessBoundary(boundary []string) ([]string, error) {
	return ValidateBusinessBoundaryWith(boundary, nil)
}

// ValidateBusinessBoundaryWith enforces ValidateBusinessBoundary together with any
// module-declared platform-reserved resource prefixes.
func ValidateBusinessBoundaryWith(boundary []string, extraResourcePrefixes []string) ([]string, error) {
	if len(boundary) == 0 {
		return nil, ErrEmptyBusinessBoundary
	}
	seen := make(map[string]struct{}, len(boundary))
	out := make([]string, 0, len(boundary))
	for _, raw := range boundary {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, fmt.Errorf("%w: empty permission entry", ErrInvalidBusinessBoundary)
		}
		if IsPlatformReservedWith(p, extraResourcePrefixes) {
			return nil, fmt.Errorf("%w: %q", ErrPlatformReservedPermission, p)
		}
		if err := ValidatePermissionRule(p); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidBusinessBoundary, err)
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out, nil
}
