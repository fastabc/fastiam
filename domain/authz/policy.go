package authz

import (
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// SubjectType distinguishes individual accounts from groups in policy bindings and grants.
type SubjectType string

// Effect is a policy rule or resource grant verdict ("ALLOW" or "DENY").
type Effect string

const (
	SubjectTypeAccount SubjectType = "account"
	SubjectTypeGroup   SubjectType = "group"

	EffectAllow Effect = "ALLOW"
	EffectDeny  Effect = "DENY"
)

// Valid reports whether s is a known SubjectType.
func (s SubjectType) Valid() bool {
	return s == SubjectTypeAccount || s == SubjectTypeGroup
}

// Valid reports whether e is a known Effect.
func (e Effect) Valid() bool {
	return e == EffectAllow || e == EffectDeny
}

// Permission describes a registered capability in module:resource.action format.
type Permission struct {
	Code        string `json:"code"`
	Module      string `json:"module,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Action      string `json:"action,omitempty"`
	Description string `json:"description,omitempty"`
	Dangerous   bool   `json:"dangerous,omitempty"`
	SystemOnly  bool   `json:"system_only,omitempty"`
}

// PolicyRole defines a reusable permission template anchored to a ScopeNode.
type PolicyRole struct {
	ID                string            `json:"id"`
	RealmID           string            `json:"realm_id,omitempty"`
	ScopeID           string            `json:"scope_id"`
	SystemRealmOnly   bool              `json:"system_realm_only"`
	AllowedScopeKinds []ScopeKind       `json:"allowed_scope_kinds,omitempty"`
	Name              string            `json:"name"`
	Description       string            `json:"description,omitempty"`
	BuiltIn           bool              `json:"built_in"`
	InheritsFrom      string            `json:"inherits_from,omitempty"`
	Rules             map[string]Effect `json:"rules"`
	ConditionJSON     string            `json:"condition_json,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

// Clone returns a deep copy of PolicyRole.
func (r PolicyRole) Clone() PolicyRole {
	r.AllowedScopeKinds = slices.Clone(r.AllowedScopeKinds)
	r.Rules = maps.Clone(r.Rules)
	return r
}

// PolicyBinding assigns a PolicyRole to an account or group at a ScopeNode within a Realm.
type PolicyBinding struct {
	ID          string      `json:"id"`
	ScopeID     string      `json:"scope_id"`
	RealmID     string      `json:"realm_id"`
	SubjectType SubjectType `json:"subject_type"`
	SubjectID   string      `json:"subject_id"`
	RoleID      string      `json:"role_id"`
	Inheritable bool        `json:"inheritable"`
	StartsAt    *time.Time  `json:"starts_at,omitempty"`
	ExpiresAt   *time.Time  `json:"expires_at,omitempty"`
	Reason      string      `json:"reason,omitempty"`
	CreatedAt   time.Time   `json:"created_at"`
}

// Clone returns a deep copy of PolicyBinding.
func (b PolicyBinding) Clone() PolicyBinding {
	b.StartsAt = cloneTimePtr(b.StartsAt)
	b.ExpiresAt = cloneTimePtr(b.ExpiresAt)
	return b
}

// ResourceGrant grants or explicitly denies an action on a virtual-leaf resource within a ScopeNode.
type ResourceGrant struct {
	ID             string          `json:"id"`
	ScopeID        string          `json:"scope_id"`
	RealmID        string          `json:"realm_id"`
	ResourceType   string          `json:"resource_type"`
	ResourceID     string          `json:"resource_id"`
	SubjectType    SubjectType     `json:"subject_type"`
	SubjectID      string          `json:"subject_id"`
	Action         string          `json:"action"`
	Effect         Effect          `json:"effect"`
	ConstraintJSON json.RawMessage `json:"constraint_json,omitempty"`
	StartsAt       *time.Time      `json:"starts_at,omitempty"`
	ExpiresAt      *time.Time      `json:"expires_at,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// Clone returns a deep copy of ResourceGrant.
func (g ResourceGrant) Clone() ResourceGrant {
	g.ConstraintJSON = slices.Clone(g.ConstraintJSON)
	g.StartsAt = cloneTimePtr(g.StartsAt)
	g.ExpiresAt = cloneTimePtr(g.ExpiresAt)
	return g
}
