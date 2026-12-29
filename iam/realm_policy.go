package iam

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// ValidateBusinessBoundary enforces that a non-system Realm's permission boundary is non-empty,
// syntactically valid, never contains "*" wildcard, and never grants reserved platform prefixes.
func ValidateBusinessBoundary(boundary []string) ([]string, error) {
	out, err := domain.ValidateBusinessBoundary(boundary)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBoundary, err)
	}
	return out, nil
}

func (r *RealmRegistry) validateBusinessBoundary(boundary []string) ([]string, error) {
	out, err := ValidateBusinessBoundary(boundary)
	if err != nil {
		return nil, err
	}
	r.mu.RLock()
	extra := r.boundaryValidator
	r.mu.RUnlock()
	if extra != nil {
		if err := extra(out); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidBoundary, err)
		}
	}
	return out, nil
}

func verifyActiveRootScopeOnTx(ctx context.Context, tx storage.Store, rootScopeID string) error {
	node, err := tx.GetScopeNode(ctx, rootScopeID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && node.DeletedAt != nil) {
		return fmt.Errorf("%w: %w: root_scope_id %q does not exist", ErrInvalidRealm, domain.ErrNotFound, rootScopeID)
	}
	return err
}

func (r *RealmRegistry) buildBusinessRealm(spec domainid.RealmSpec) (domainid.Realm, error) {
	id := strings.ToLower(strings.TrimSpace(spec.ID))
	if !realmIDPattern.MatchString(id) || id == domainid.SystemRealmID {
		return domainid.Realm{}, fmt.Errorf("%w: invalid realm id %q", ErrInvalidRealm, spec.ID)
	}
	rootScope := strings.TrimSpace(spec.RootScopeID)
	if rootScope == "" {
		return domainid.Realm{}, fmt.Errorf("%w: root_scope_id is required", ErrInvalidRealm)
	}
	boundary, err := r.validateBusinessBoundary(spec.Boundary)
	if err != nil {
		return domainid.Realm{}, err
	}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		name = id
	}
	enabled := true
	if spec.Enabled != nil {
		enabled = *spec.Enabled
	}
	authPol := domainid.DefaultAuthPolicy()
	if spec.AuthPolicy != nil {
		authPol, err = normalizeAuthPolicy(*spec.AuthPolicy)
		if err != nil {
			return domainid.Realm{}, err
		}
	}
	defSess := domainid.DefaultSessionPolicy(id, "")
	sessPol := defSess
	if spec.SessionPolicy != nil {
		sessPol = normalizeSessionPolicy(id, *spec.SessionPolicy, defSess)
	}
	return domainid.Realm{
		ID:            id,
		Name:          name,
		Description:   strings.TrimSpace(spec.Description),
		System:        false,
		Enabled:       enabled,
		RootScopeID:   rootScope,
		Boundary:      boundary,
		AuthPolicy:    authPol,
		SessionPolicy: sessPol,
		Metadata:      maps.Clone(spec.Metadata),
	}, nil
}

func normalizeAuthPolicy(p domainid.AuthPolicy) (domainid.AuthPolicy, error) {
	out := p.Clone()
	normPW := toAuthkitPasswordPolicy(out.PasswordPolicy).Normalized()
	out.PasswordPolicy = domainid.PasswordPolicy{
		MinLength:           normPW.MinLength,
		RequireUppercase:    normPW.RequireUppercase,
		RequireLowercase:    normPW.RequireLowercase,
		RequireDigit:        normPW.RequireDigit,
		RequireSpecial:      normPW.RequireSpecial,
		MaxFailedAttempts:   normPW.MaxFailedAttempts,
		LockDurationMinutes: normPW.LockDurationMinutes,
	}
	switch out.MFAMode {
	case "":
		out.MFAMode = domainid.MFAModeOptional
	case domainid.MFAModeOff, domainid.MFAModeOptional, domainid.MFAModeRequired:
	default:
		return domainid.AuthPolicy{}, fmt.Errorf("%w: invalid mfa_mode %q", ErrInvalidRealm, out.MFAMode)
	}
	cleanRoles := make([]string, 0, len(out.DefaultRoleIDs))
	seen := make(map[string]struct{}, len(out.DefaultRoleIDs))
	for _, rid := range out.DefaultRoleIDs {
		rid = strings.TrimSpace(rid)
		if rid == "" {
			continue
		}
		if _, dup := seen[rid]; !dup {
			seen[rid] = struct{}{}
			cleanRoles = append(cleanRoles, rid)
		}
	}
	out.DefaultRoleIDs = cleanRoles
	return out, nil
}

func normalizeSessionPolicy(realmID string, in, fallback domainid.SessionPolicy) domainid.SessionPolicy {
	out := in
	if out.TTLSeconds <= 0 {
		if fallback.TTLSeconds > 0 {
			out.TTLSeconds = fallback.TTLSeconds
		} else {
			out.TTLSeconds = 86400
		}
	}
	if out.IdleTimeoutSeconds < 0 {
		out.IdleTimeoutSeconds = 0
	}
	out.CookieName = strings.TrimSpace(out.CookieName)
	if out.CookieName == "" {
		if fallback.CookieName != "" {
			out.CookieName = fallback.CookieName
		} else {
			out.CookieName = "_iam_" + realmID + "_session"
		}
	}
	out.CookiePath = strings.TrimSpace(out.CookiePath)
	if out.CookiePath == "" {
		if fallback.CookiePath != "" {
			out.CookiePath = fallback.CookiePath
		} else {
			out.CookiePath = "/"
		}
	} else if !strings.HasPrefix(out.CookiePath, "/") {
		out.CookiePath = "/" + out.CookiePath
	}
	return out
}

func toAuthkitPasswordPolicy(p domainid.PasswordPolicy) password.Policy {
	return password.Policy{
		MinLength:           p.MinLength,
		RequireUppercase:    p.RequireUppercase,
		RequireLowercase:    p.RequireLowercase,
		RequireDigit:        p.RequireDigit,
		RequireSpecial:      p.RequireSpecial,
		MaxFailedAttempts:   p.MaxFailedAttempts,
		LockDurationMinutes: p.LockDurationMinutes,
	}
}
