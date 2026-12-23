// Package audit defines pure operational audit and authentication login event contracts.
package audit

import (
	"context"
	"time"
)

// Outcome represents the canonical outcome enum for operational audit events.
type Outcome string

const (
	OutcomeSuccess Outcome = "SUCCESS"
	OutcomeDenied  Outcome = "DENIED"
	OutcomeError   Outcome = "ERROR"
)

// LoginOutcome represents the canonical outcome enum for authentication login events.
type LoginOutcome string

const (
	LoginOutcomeSuccess LoginOutcome = "SUCCESS"
	LoginOutcomeFailure LoginOutcome = "FAILURE"
)

// Input describes an operational audit event to persist.
type Input struct {
	RealmID      string         `json:"realm_id,omitempty"`
	ActorID      string         `json:"actor_id,omitempty"`
	ActorName    string         `json:"actor_name,omitempty"`
	IP           string         `json:"ip,omitempty"`
	RequestID    string         `json:"request_id,omitempty"`
	Source       string         `json:"source,omitempty"`
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type,omitempty"`
	ResourceID   string         `json:"resource_id,omitempty"`
	ScopeID      string         `json:"scope_id,omitempty"`
	Target       string         `json:"target,omitempty"`
	Result       Outcome        `json:"result,omitempty"`
	Before       any            `json:"before,omitempty"`
	After        any            `json:"after,omitempty"`
	BeforeJSON   string         `json:"before_json,omitempty"`
	AfterJSON    string         `json:"after_json,omitempty"`
	Detail       map[string]any `json:"detail,omitempty"`
	OccurredAt   time.Time      `json:"occurred_at,omitempty"`
}

// LoginInput describes an authentication event to persist (without any secret material).
type LoginInput struct {
	RealmID       string
	AccountID     string
	SessionID     string
	Identifier    string
	IP            string
	Method        string
	Result        LoginOutcome
	FailureReason string
	UserAgent     string
	OccurredAt    time.Time
}

// Writer records operational audit events without coupling callers to storage implementations.
type Writer interface {
	Record(ctx context.Context, in Input) error
	RecordFromContext(ctx context.Context, in Input) error
}

// Sink receives committed operational audit events post-commit for external fan-out.
type Sink interface {
	OnAuditEvent(ctx context.Context, ev Event)
}

// ValidOutcome reports whether outcome is a canonical operational audit outcome value.
func ValidOutcome(outcome Outcome) bool {
	return outcome == OutcomeSuccess || outcome == OutcomeDenied || outcome == OutcomeError
}

// ValidLoginOutcome reports whether outcome is a canonical authentication login outcome value.
func ValidLoginOutcome(outcome LoginOutcome) bool {
	return outcome == LoginOutcomeSuccess || outcome == LoginOutcomeFailure
}

// Event records an immutable operational audit trail entry tagged by RealmID and ScopeID.
type Event struct {
	ID           string    `json:"id"`
	OccurredAt   time.Time `json:"occurred_at"`
	RealmID      string    `json:"realm_id"`
	ActorID      string    `json:"actor_id"`
	ActorName    string    `json:"actor_name"`
	IP           string    `json:"ip,omitempty"`
	RequestID    string    `json:"request_id,omitempty"`
	ScopeID      string    `json:"scope_id"`
	ResourceType string    `json:"resource_type,omitempty"`
	ResourceID   string    `json:"resource_id,omitempty"`
	Action       string    `json:"action"`
	Target       string    `json:"target,omitempty"`
	Result       Outcome   `json:"result"`
	BeforeJSON   string    `json:"before_json,omitempty"`
	AfterJSON    string    `json:"after_json,omitempty"`
}

// LoginEvent records an authentication outcome for a Realm without storing any credential material.
type LoginEvent struct {
	ID            string       `json:"id"`
	RealmID       string       `json:"realm_id"`
	AccountID     string       `json:"account_id,omitempty"`
	SessionID     string       `json:"session_id,omitempty"`
	Identifier    string       `json:"identifier,omitempty"`
	OccurredAt    time.Time    `json:"occurred_at"`
	IP            string       `json:"ip,omitempty"`
	Method        string       `json:"method"`
	Result        LoginOutcome `json:"result"`
	FailureReason string       `json:"failure_reason,omitempty"`
	UserAgent     string       `json:"user_agent,omitempty"`
}

// Filter narrows paginated audit trail queries.
type Filter struct {
	RealmID      string
	ScopeID      string
	ScopeIDs     []string
	ResourceType string
	ResourceID   string
	ActorID      string
	Action       string
	Result       Outcome
	Search       string
	Since        *time.Time
	Until        *time.Time
	Limit        int
	Offset       int
}
