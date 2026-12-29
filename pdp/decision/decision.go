// Package decision defines fastiam's transport-neutral authorization decision
// contract. It does not open listeners, authenticate subjects, or evaluate
// policy; an implementing authority is supplied by the host runtime.
package decision

import (
	"context"
	"errors"
	"regexp"

	"github.com/fastabc/fastiam/domain"
)

const (
	MaxBatchItems         = 200
	MaxMessageBytes       = 256 << 10
	MaxTokenBytes         = 8 << 10
	MaxResourceAttributes = 32
)

var (
	ErrInvalid      = errors.New("decision: invalid request")
	ErrUnauthorized = errors.New("decision: invalid credentials")
	ErrForbidden    = errors.New("decision: caller not authorized")
	ErrUnavailable  = errors.New("decision: decision unavailable")

	idPattern = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$")
)

// ValidWorkloadURI validates that uri is a well-formed SPIFFE workload URI (spiffe://<trust-domain>/<path>).
func ValidWorkloadURI(raw string) bool {
	return domain.ValidateSPIFFEURI(raw) == nil
}

// CheckInput is a single Scope + optional Virtual Leaf authorization query.
type CheckInput struct {
	ScopeID            string            `json:"scope_id"`
	Permission         string            `json:"permission"`
	ResourceType       string            `json:"resource_type,omitempty"`
	ResourceID         string            `json:"resource_id,omitempty"`
	ResourceAttributes map[string]string `json:"resource_attributes,omitempty"`
	AtLeastRevision    int64             `json:"at_least_revision,omitempty"`
}

// Valid checks the wire shape, not the subject or policy decision.
func (q CheckInput) Valid() bool {
	if !idPattern.MatchString(q.ScopeID) || domain.ValidatePermissionCode(q.Permission) != nil || q.AtLeastRevision < 0 {
		return false
	}
	if len(q.ResourceAttributes) > MaxResourceAttributes {
		return false
	}
	if q.ResourceID == "" && q.ResourceType == "" {
		return len(q.ResourceAttributes) == 0
	}
	return idPattern.MatchString(q.ResourceID) && idPattern.MatchString(q.ResourceType)
}

// Decision is the canonical wire verdict returned by PDP transports.
type Decision string

const (
	Allow Decision = "DECISION_ALLOW"
	Deny  Decision = "DECISION_DENY"
)

// CheckOutput is a single evaluated authorization outcome tied to a consistent policy revision.
type CheckOutput struct {
	Decision          Decision `json:"decision"`
	DecisionID        string   `json:"decision_id"`
	EvaluatedRevision int64    `json:"evaluated_revision"`
}

// Authority verifies the calling workload client (via SPIFFE URI), validates the subject credential,
// enforces realm & client permission boundaries, and evaluates every check atomically on a single snapshot.
type Authority interface {
	Evaluate(ctx context.Context, clientURI, token string, checks []CheckInput) ([]Decision, int64, error)
}

// Decider evaluates already transport-verified workload identity and a subject
// bearer as separate inputs. Implementations must fail closed and evaluate a
// batch atomically on one policy revision. Transport adapters must derive the
// workload from verified mTLS, never from a header or client-supplied payload.
type Decider interface {
	Check(ctx context.Context, verifiedURI, subjectBearer string, in CheckInput) (CheckOutput, error)
	BatchCheck(ctx context.Context, verifiedURI, subjectBearer string, in []CheckInput) ([]CheckOutput, error)
}

// A ForwardRoute is an exact, pre-configured mapping for one trusted mTLS gateway.
// The gateway must overwrite X-Forwarded-Method and X-Forwarded-Uri. Dynamic object-level
// checks must use POST /api/v1/pdp/check with the target resolved by the host.
type ForwardRoute struct {
	URI    string
	Method string
	Path   string
	Target CheckInput
}
