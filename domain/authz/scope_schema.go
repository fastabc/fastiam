package authz

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
)

var (
	ErrInvalidScopeKind = errors.New("authz: invalid child kind for parent")
	ErrInvalidScopeID   = errors.New("authz: invalid scope id")
	ErrInvalidScopePath = errors.New("authz: invalid scope path")
	ErrMaxDepthExceeded = errors.New("authz: max tree depth exceeded")
	ErrScopeCycle       = errors.New("authz: cannot move node into itself or descendant")
	ErrRootImmutable    = errors.New("authz: root node cannot be moved or deleted")
	ErrScopeAnchored    = errors.New("authz: scope subtree is anchored by an active entity")
	ErrScopeMoveBlocked = errors.New("authz: scope move violates domain anchor invariant")
)

// MaxScopeDepth limits arbitrary nesting to prevent runaway materialized paths.
const MaxScopeDepth = 16

// ScopeSchema declares legal parent-to-child Kind transitions in the Typed Scope Tree.
type ScopeSchema struct {
	Name            string              `json:"name,omitempty"`
	MaxDepth        int                 `json:"max_depth,omitempty"`
	AllowedChildren map[string][]string `json:"allowed_children"`
}

// Clone returns a deep copy of ScopeSchema.
func (s ScopeSchema) Clone() ScopeSchema {
	out := ScopeSchema{
		Name:            s.Name,
		MaxDepth:        s.MaxDepth,
		AllowedChildren: make(map[string][]string, len(s.AllowedChildren)),
	}
	for k, v := range s.AllowedChildren {
		out.AllowedChildren[k] = slices.Clone(v)
	}
	return out
}

// EnterpriseScopeSchema returns a schema modeling multi-organization hierarchies.
func EnterpriseScopeSchema() ScopeSchema {
	return ScopeSchema{
		Name:     "enterprise",
		MaxDepth: MaxScopeDepth,
		AllowedChildren: map[string][]string{
			"platform": {"org"},
			"org":      {"folder", "project", "channel"},
			"folder":   {"folder", "project", "channel"},
			"project":  {"channel"},
		},
	}
}

// StandardScopeSchema returns a schema keeping tenant sites and projects under their tenant scope.
func StandardScopeSchema() ScopeSchema {
	return ScopeSchema{
		Name:     "standard",
		MaxDepth: MaxScopeDepth,
		AllowedChildren: map[string][]string{
			"platform": {"org", "tenant"},
			"org":      {"org", "tenant"},
			"tenant":   {"site", "folder", "project"},
			"folder":   {"folder", "project", "site"},
			"project":  {"site"},
		},
	}
}

// UnrestrictedScopeSchema permits any child kind up to MaxScopeDepth.
func UnrestrictedScopeSchema() ScopeSchema {
	return ScopeSchema{
		Name:            "custom",
		MaxDepth:        MaxScopeDepth,
		AllowedChildren: map[string][]string{},
	}
}

// EffectiveMaxDepth returns the active depth bound capped at MaxScopeDepth.
func (s ScopeSchema) EffectiveMaxDepth() int {
	if s.MaxDepth <= 0 || s.MaxDepth > MaxScopeDepth {
		return MaxScopeDepth
	}
	return s.MaxDepth
}

// ValidateChild checks whether childKind is allowed directly under parentKind.
func (s ScopeSchema) ValidateChild(parentKind, childKind string) error {
	if !ScopeKind(parentKind).Valid() || !ScopeKind(childKind).Valid() {
		return ErrInvalidScopeKind
	}
	if len(s.AllowedChildren) == 0 {
		return nil
	}
	allowed, ok := s.AllowedChildren[parentKind]
	if !ok || !slices.Contains(allowed, childKind) {
		return ErrInvalidScopeKind
	}
	return nil
}

var scopeIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// ValidateScopeID checks that a scope node ID is safe for materialized paths and URLs.
func ValidateScopeID(id string) error {
	if !scopeIDPattern.MatchString(id) {
		return fmt.Errorf("%w: %q (expected 1-64 ASCII letters, digits, '_' or '-', starting with letter/digit)", ErrInvalidScopeID, id)
	}
	return nil
}
