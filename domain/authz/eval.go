package authz

import (
	"maps"
	"time"

	"github.com/fastabc/fastiam/domain/identity"
)

// ResourceRef identifies a virtual-leaf resource attached to a container ScopeNode.
type ResourceRef struct {
	Type       string            `json:"type"`
	ID         string            `json:"id"`
	OwnerID    string            `json:"owner_id,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Clone returns a deep copy of ResourceRef.
func (r *ResourceRef) Clone() *ResourceRef {
	if r == nil {
		return nil
	}
	return &ResourceRef{
		Type:       r.Type,
		ID:         r.ID,
		OwnerID:    r.OwnerID,
		Attributes: maps.Clone(r.Attributes),
	}
}

// EvalTarget represents the authorization target in the Typed Scope Tree + Virtual Leaf model.
type EvalTarget struct {
	ScopeID          string       `json:"scope_id"`
	Resource         *ResourceRef `json:"resource,omitempty"`
	ConstraintTarget any          `json:"-"`
}

// Clone returns a deep copy of EvalTarget.
func (t EvalTarget) Clone() EvalTarget {
	return EvalTarget{
		ScopeID:          t.ScopeID,
		Resource:         t.Resource.Clone(),
		ConstraintTarget: t.ConstraintTarget,
	}
}

// PolicyRequest describes a single authorization check.
type PolicyRequest struct {
	Principal  identity.Principal `json:"principal"`
	Target     EvalTarget         `json:"target"`
	Permission string             `json:"permission"`
	Env        map[string]string  `json:"env,omitempty"`
	Now        time.Time          `json:"now,omitempty"`
}

// PolicyTraceStatus records the outcome of one authorization stage.
type PolicyTraceStatus string

const (
	TracePass  PolicyTraceStatus = "pass"
	TraceAllow PolicyTraceStatus = "allow"
	TraceDeny  PolicyTraceStatus = "deny"
	TraceSkip  PolicyTraceStatus = "skip"
	TraceError PolicyTraceStatus = "error"
)

// Valid reports whether s is a known trace status.
func (s PolicyTraceStatus) Valid() bool {
	switch s {
	case TracePass, TraceAllow, TraceDeny, TraceSkip, TraceError:
		return true
	default:
		return false
	}
}

// PolicyTraceStep records one stage in the 6-step policy evaluation pipeline.
type PolicyTraceStep struct {
	Step   int               `json:"step"`
	Name   string            `json:"name"`
	Status PolicyTraceStatus `json:"status"`
	Detail string            `json:"detail,omitempty"`
}

// PolicyDecision is the outcome of a policy evaluation.
type PolicyDecision struct {
	Allowed     bool              `json:"allowed"`
	Reason      string            `json:"reason,omitempty"`
	MatchedRole string            `json:"matched_role,omitempty"`
	Revision    int64             `json:"revision,omitempty"`
	Trace       []PolicyTraceStep `json:"trace,omitempty"`
}
