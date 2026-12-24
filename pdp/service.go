// Package pdp implements the opt-in, transport-independent fail-closed Policy Decision Point.
package pdp

import (
	"context"
	"errors"
	"time"

	"github.com/fastabc/fastiam/pdp/decision"
	"github.com/fastabc/fastkit/cryptox"
)

// DefaultTimeout bounds each PDP authorization evaluation.
const DefaultTimeout = 2 * time.Second

// DecisionService enforces fail-closed input validation, batch limits, timeouts, and minimum revisions.
type DecisionService struct {
	authority decision.Authority
	timeout   time.Duration
}

var _ decision.Decider = (*DecisionService)(nil)

// Option configures DecisionService behavior.
type Option func(*DecisionService)

// WithTimeout overrides the per-evaluation timeout (defaults to DefaultTimeout).
func WithTimeout(d time.Duration) Option {
	return func(s *DecisionService) {
		if d > 0 {
			s.timeout = d
		}
	}
}

// New constructs a DecisionService backed by authority.
func New(authority decision.Authority, opts ...Option) (*DecisionService, error) {
	if authority == nil {
		return nil, decision.ErrInvalid
	}
	s := &DecisionService{authority: authority, timeout: DefaultTimeout}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// Check evaluates a single check for an already-verified workload SPIFFE URI and subject Bearer token.
func (s *DecisionService) Check(ctx context.Context, uri, token string, in decision.CheckInput) (decision.CheckOutput, error) {
	out, err := s.BatchCheck(ctx, uri, token, []decision.CheckInput{in})
	if err != nil {
		return decision.CheckOutput{}, err
	}
	return out[0], nil
}

// BatchCheck evaluates 1..200 checks atomically against one policy revision.
func (s *DecisionService) BatchCheck(ctx context.Context, uri, token string, checks []decision.CheckInput) ([]decision.CheckOutput, error) {
	if s == nil || s.authority == nil {
		return nil, decision.ErrUnavailable
	}
	if !decision.ValidWorkloadURI(uri) {
		return nil, decision.ErrForbidden
	}
	if !decision.ValidToken(token) {
		return nil, decision.ErrUnauthorized
	}
	if len(checks) == 0 || len(checks) > decision.MaxBatchItems {
		return nil, decision.ErrInvalid
	}
	var floor int64
	for _, q := range checks {
		if !q.Valid() {
			return nil, decision.ErrInvalid
		}
		floor = max(floor, q.AtLeastRevision)
	}
	timeout := s.timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	verdicts, revision, err := s.authority.Evaluate(ctx, uri, token, checks)
	if cause := ctx.Err(); cause != nil {
		return nil, cause
	}
	if err != nil {
		for _, known := range []error{decision.ErrInvalid, decision.ErrUnauthorized, decision.ErrForbidden, context.Canceled, context.DeadlineExceeded} {
			if errors.Is(err, known) {
				return nil, known
			}
		}
		return nil, decision.ErrUnavailable
	}
	if revision < floor || len(verdicts) != len(checks) {
		return nil, decision.ErrUnavailable
	}
	results := make([]decision.CheckOutput, len(checks))
	for i, v := range verdicts {
		if v != decision.Allow && v != decision.Deny {
			return nil, decision.ErrUnavailable
		}
		decisionID, err := cryptox.RandomID("dec")
		if err != nil {
			return nil, decision.ErrUnavailable
		}
		results[i] = decision.CheckOutput{Decision: v, DecisionID: decisionID, EvaluatedRevision: revision}
	}
	return results, nil
}
