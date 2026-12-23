package policy

import (
	"fmt"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	"slices"
	"strings"
	"sync"
)

var (
	ErrPlatformReservedPermission = domain.ErrPlatformReservedPermission
	ErrEmptyBusinessBoundary      = domain.ErrEmptyBusinessBoundary
	ErrInvalidPermissionKey       = domain.ErrInvalidPermissionCode
)

// PermissionTreeResource groups permissions under one resource inside a module.
type PermissionTreeResource struct {
	Key         string             `json:"key"`
	Label       string             `json:"label"`
	Permissions []authz.Permission `json:"permissions"`
}

// PermissionTreeGroup represents a top-level module node in the 3-level permission picker tree.
type PermissionTreeGroup struct {
	Key       string                   `json:"key"`
	Label     string                   `json:"label"`
	Resources []PermissionTreeResource `json:"resources"`
}

// ValidPermissionKey reports whether code matches the canonical module:resource.action syntax.
func ValidPermissionKey(code string) bool {
	return domain.ValidatePermissionCode(code) == nil
}

// Registry holds all registered permissions for Studio UI rendering, validation, and Effective evaluation.
type Registry struct {
	mu                       sync.RWMutex
	perms                    map[string]authz.Permission
	reservedResourcePrefixes []string
}

// NewRegistry creates a permission registry pre-seeded with built-in core IAM platform permissions.
func NewRegistry() *Registry {
	r := &Registry{perms: make(map[string]authz.Permission)}
	r.RegisterBuiltin()
	return r
}

func (r *Registry) addReservedResourcePrefixLocked(prefix string) {
	p, ok := domain.NormalizePlatformReservedResourcePrefix(prefix)
	if !ok {
		return
	}
	if !slices.Contains(r.reservedResourcePrefixes, p) {
		r.reservedResourcePrefixes = append(r.reservedResourcePrefixes, p)
	}
}

func (r *Registry) normalizePermissionLocked(p authz.Permission) authz.Permission {
	if p.Module == "" || p.Resource == "" || p.Action == "" {
		if mod, rest, ok := strings.Cut(p.Code, ":"); ok {
			if p.Module == "" {
				p.Module = mod
			}
			if res, act, ok := strings.Cut(rest, "."); ok {
				if p.Resource == "" {
					p.Resource = res
				}
				if p.Action == "" {
					p.Action = act
				}
			}
		}
	}
	if domain.IsPlatformReservedWith(p.Code, r.reservedResourcePrefixes) {
		p.SystemOnly = true
	} else if p.SystemOnly && p.Module != "" && p.Resource != "" {
		r.addReservedResourcePrefixLocked(p.Module + ":" + p.Resource + ".")
	}
	return p
}

// RegisterPlatformReservedResourcePrefixes registers App-scoped module resource
// prefixes (formatted as "<module>:<resource>.") reserved for the built-in system realm.
func (r *Registry) RegisterPlatformReservedResourcePrefixes(prefixes ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, prefix := range prefixes {
		r.addReservedResourcePrefixLocked(prefix)
	}
	for code, p := range r.perms {
		if !p.SystemOnly && domain.IsPlatformReservedWith(p.Code, r.reservedResourcePrefixes) {
			p.SystemOnly = true
			r.perms[code] = p
		}
	}
}

// ReservedResourcePrefixes returns a copy of App-scoped platform-reserved resource prefixes.
func (r *Registry) ReservedResourcePrefixes() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.reservedResourcePrefixes)
}

// IsPlatformReserved reports whether pattern touches built-in platform namespaces,
// global wildcard "*", or any App-scoped reserved resource prefix registered on r.
func (r *Registry) IsPlatformReserved(pattern string) bool {
	if r == nil {
		return domain.IsPlatformReserved(pattern)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return domain.IsPlatformReservedWith(pattern, r.reservedResourcePrefixes)
}

// ValidateBusinessBoundary ensures a non-system Realm has a non-empty permission boundary
// that never grants built-in or App-scoped platform-reserved namespaces or "*".
func (r *Registry) ValidateBusinessBoundary(boundary []string) error {
	_, err := domain.ValidateBusinessBoundaryWith(boundary, r.ReservedResourcePrefixes())
	return err
}

// ValidateRoleForRealm verifies that a non-system role never includes built-in or
// App-scoped platform-reserved ALLOW rules.
func (r *Registry) ValidateRoleForRealm(role authz.PolicyRole) error {
	if role.SystemRealmOnly {
		return nil
	}
	for pat, effect := range role.Rules {
		if strings.EqualFold(effect, authz.EffectAllow) && r.IsPlatformReserved(pat) {
			return ErrPlatformReservedPermission
		}
	}
	return nil
}

// Register adds or updates one or more permission definitions.
func (r *Registry) Register(perms ...authz.Permission) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range perms {
		if p.Code == "" {
			continue
		}
		p = r.normalizePermissionLocked(p)
		r.perms[p.Code] = p
	}
}

// RegisterNew validates each permission key and inserts it only if not already registered.
func (r *Registry) RegisterNew(perms ...authz.Permission) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range perms {
		if !ValidPermissionKey(p.Code) {
			return fmt.Errorf("%w: %q", ErrInvalidPermissionKey, p.Code)
		}
		if _, exists := r.perms[p.Code]; exists {
			return fmt.Errorf("policy: permission %q already registered", p.Code)
		}
	}
	for _, p := range perms {
		p = r.normalizePermissionLocked(p)
		r.perms[p.Code] = p
	}
	return nil
}

// Has reports whether code is registered.
func (r *Registry) Has(code string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.perms[code]
	return ok
}

// List returns registered permissions sorted by code.
// When includeSystem is false, system-only and platform-reserved permissions are excluded.
func (r *Registry) List(includeSystem bool) []authz.Permission {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]authz.Permission, 0, len(r.perms))
	for _, p := range r.perms {
		if !includeSystem && (p.SystemOnly || domain.IsPlatformReservedWith(p.Code, r.reservedResourcePrefixes)) {
			continue
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b authz.Permission) int { return strings.Compare(a.Code, b.Code) })
	return out
}

// Tree returns registered permissions grouped as Module -> Resource -> Permission for Studio UI pickers.
func (r *Registry) Tree(includeSystem bool) []PermissionTreeGroup {
	perms := r.List(includeSystem)
	byMod := make(map[string]map[string][]authz.Permission)
	for _, p := range perms {
		mod := p.Module
		if mod == "" {
			mod = "general"
		}
		res := p.Resource
		if res == "" {
			res = "default"
		}
		if byMod[mod] == nil {
			byMod[mod] = make(map[string][]authz.Permission)
		}
		byMod[mod][res] = append(byMod[mod][res], p)
	}
	mods := make([]string, 0, len(byMod))
	for mod := range byMod {
		mods = append(mods, mod)
	}
	slices.Sort(mods)

	groups := make([]PermissionTreeGroup, 0, len(mods))
	for _, mod := range mods {
		resMap := byMod[mod]
		resNames := make([]string, 0, len(resMap))
		for rn := range resMap {
			resNames = append(resNames, rn)
		}
		slices.Sort(resNames)
		resources := make([]PermissionTreeResource, 0, len(resNames))
		for _, rn := range resNames {
			list := resMap[rn]
			slices.SortFunc(list, func(a, b authz.Permission) int { return strings.Compare(a.Code, b.Code) })
			resources = append(resources, PermissionTreeResource{Key: rn, Label: rn, Permissions: list})
		}
		groups = append(groups, PermissionTreeGroup{Key: mod, Label: mod, Resources: resources})
	}
	return groups
}

// RegisterBuiltin seeds the core fastiam platform IAM permissions.
func (r *Registry) RegisterBuiltin() {
	r.Register(authz.Permission{Code: "realm:config.read", Description: "View realm configurations", SystemOnly: true}, authz.Permission{Code: "realm:config.write", Description: "Create, edit, or delete realms and boundaries", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "client:apps.read", Description: "View realm clients and workloads", SystemOnly: true}, authz.Permission{Code: "client:apps.write", Description: "Create, edit, rotate secrets, or delete clients", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "idp:providers.read", Description: "View identity providers", SystemOnly: true}, authz.Permission{Code: "idp:providers.write", Description: "Configure OAuth2, OIDC, or LDAP identity providers", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "scope:nodes.read", Description: "View scope tree nodes", SystemOnly: true}, authz.Permission{Code: "scope:nodes.write", Description: "Create, edit, or move scope tree nodes", SystemOnly: true}, authz.Permission{Code: "scope:nodes.delete", Description: "Soft-delete, restore, or purge scope tree nodes", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "scope:nodes.boundary", Description: "Modify scope permission boundaries", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "iam:accounts.read", Description: "View accounts directory", SystemOnly: true}, authz.Permission{Code: "iam:accounts.write", Description: "Create, update, unlock, disable, or reset accounts", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "iam:groups.read", Description: "View groups and memberships", SystemOnly: true}, authz.Permission{Code: "iam:groups.write", Description: "Manage groups and memberships", SystemOnly: true}, authz.Permission{Code: "iam:invitations.read", Description: "View account invitations", SystemOnly: true}, authz.Permission{Code: "iam:invitations.write", Description: "Create or revoke account invitations", SystemOnly: true}, authz.Permission{Code: "iam:roles.read", Description: "View roles and permission rules", SystemOnly: true}, authz.Permission{Code: "iam:roles.write", Description: "Create, edit, or delete roles", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "iam:bindings.read", Description: "View role bindings and resource grants", SystemOnly: true}, authz.Permission{Code: "iam:bindings.write", Description: "Assign or revoke role bindings and resource grants", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "audit:logs.read", Description: "View operational audit logs and login events", SystemOnly: true}, authz.Permission{Code: "system:settings.read", Description: "View system settings", SystemOnly: true}, authz.Permission{Code: "system:settings.write", Description: "Update system settings", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "tenant:catalog.read", Description: "View tenants and database pool bindings", SystemOnly: true}, authz.Permission{Code: "tenant:catalog.write", Description: "Create, update, or retire tenants", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "site:config.read", Description: "View site route and domain bindings", SystemOnly: true}, authz.Permission{Code: "site:config.write", Description: "Create, update, or delete site route bindings", Dangerous: true, SystemOnly: true}, authz.Permission{Code: "pool:config.read", Description: "View registered physical database pools", SystemOnly: true}, authz.Permission{Code: "pool:config.write", Description: "Manage physical database pool bindings", Dangerous: true, SystemOnly: true})
}

// MatchPattern checks whether a concrete permission code matches a pattern supporting "*", "mod:*", "mod:res.*".
func MatchPattern(pattern, perm string) bool {
	if pattern == "" || perm == "" {
		return false
	}
	if pattern == "*" || pattern == perm {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(perm, prefix)
	}
	return false
}

// MatchAnyPattern returns true if any pattern in patterns matches concrete permission perm.
func MatchAnyPattern(patterns []string, perm string) bool {
	for _, pat := range patterns {
		if MatchPattern(pat, perm) {
			return true
		}
	}
	return false
}

// PatternCovers reports whether holding pattern `holder` strictly subsumes every permission matched by `target`.
// Unlike finite permission enumeration, PatternCovers prevents narrowing wildcards or enumerations from delegating broader wildcards.
func PatternCovers(holder, target string) bool {
	if holder == "" || target == "" {
		return false
	}
	if holder == "*" || holder == target {
		return true
	}
	if !strings.HasSuffix(holder, "*") {
		return false
	}
	if target == "*" {
		return false
	}
	hPrefix := strings.TrimSuffix(holder, "*")
	if strings.HasSuffix(target, "*") {
		tPrefix := strings.TrimSuffix(target, "*")
		return strings.HasPrefix(tPrefix, hPrefix)
	}
	return strings.HasPrefix(target, hPrefix)
}

// PatternCoversAny reports whether any pattern in holders covers target.
func PatternCoversAny(holders []string, target string) bool {
	for _, h := range holders {
		if PatternCovers(h, target) {
			return true
		}
	}
	return false
}

// PatternsOverlap reports whether two permission patterns share at least one possible matching permission.
func PatternsOverlap(a, b string) bool {
	return PatternCovers(a, b) || PatternCovers(b, a)
}

// ValidateBusinessBoundary ensures a non-system Realm has a non-empty permission boundary
// that never grants platform-reserved namespaces or "*".
func ValidateBusinessBoundary(boundary []string) error {
	_, err := domain.ValidateBusinessBoundary(boundary)
	return err
}
