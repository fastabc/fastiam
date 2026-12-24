// Package authz defines pure authorization domain models:
// scope nodes, permissions, policy roles, bindings, resource grants, and evaluation contracts.
package authz

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// RootScopeID is the immutable root node identifier of the Typed Scope Tree.
const RootScopeID = "root"

// ScopeKind identifies a schema-defined node kind. Hosts can define custom kinds.
type ScopeKind string

// ScopeKindPlatform is the default root node kind used by built-in schemas.
const ScopeKindPlatform ScopeKind = "platform"

// Valid reports whether a kind is non-empty and canonical.
func (k ScopeKind) Valid() bool { return k != "" && strings.TrimSpace(string(k)) == string(k) }

// ScopeNode is an arbitrary-depth node in the Typed Scope Tree using Materialized Path.
type ScopeNode struct {
	ID         string            `json:"id"`
	ParentID   string            `json:"parent_id,omitempty"`
	Path       string            `json:"path"`
	Depth      int               `json:"depth"`
	Kind       ScopeKind         `json:"kind"`
	Slug       string            `json:"slug"`
	Name       string            `json:"name"`
	Boundary   []string          `json:"boundary,omitempty"`
	OwnerID    string            `json:"owner_id,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
	DeletedAt  *time.Time        `json:"deleted_at,omitempty"`
}

// AncestorIDs returns the ordered scope IDs along the node's materialized path.
func (n ScopeNode) AncestorIDs() []string {
	trimmed := strings.Trim(n.Path, "/")
	if trimmed == "" {
		if n.ID == "" {
			return nil
		}
		return []string{n.ID}
	}
	parts := strings.Split(trimmed, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Clone returns a deep copy of ScopeNode.
func (n ScopeNode) Clone() ScopeNode {
	n.Boundary = slices.Clone(n.Boundary)
	n.Attributes = maps.Clone(n.Attributes)
	n.DeletedAt = cloneTimePtr(n.DeletedAt)
	return n
}

func cloneTimePtr(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
