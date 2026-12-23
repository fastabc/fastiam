package pdp

import (
	"context"
	"errors"

	"github.com/fastabc/fastiam/pdp/decision"
)

// SpanStarter abstracts distributed tracing without coupling pdp to any telemetry SDK.
type SpanStarter interface {
	Start(ctx context.Context, name string) (context.Context, func(err error))
}

// MetricsObserver records low-cardinality PDP authorization check outcomes.
type MetricsObserver interface {
	ObservePDPCheck(op, outcome string)
}

type observedAuthority struct {
	next    decision.Authority
	metrics MetricsObserver
	tracer  SpanStarter
}

// ObserveAuthority instruments a PDP authority without recording callers, subjects, or tokens.
func ObserveAuthority(next decision.Authority, metrics MetricsObserver, tracer SpanStarter) (decision.Authority, error) {
	if next == nil || metrics == nil {
		return nil, errors.New("pdp: missing authority or metrics")
	}
	return &observedAuthority{next: next, metrics: metrics, tracer: tracer}, nil
}

func (a *observedAuthority) Evaluate(ctx context.Context, clientURI, token string, checks []decision.CheckInput) ([]decision.Decision, int64, error) {
	op := "check"
	if len(checks) > 1 {
		op = "batch_check"
	}
	finish := func(error) {}
	if a.tracer != nil {
		nextCtx, end := a.tracer.Start(ctx, "pdp."+op)
		if nextCtx != nil {
			ctx = nextCtx
		}
		if end != nil {
			finish = end
		}
	}

	results, rev, err := a.next.Evaluate(ctx, clientURI, token, checks)
	outcome := "allow"
	switch {
	case err != nil:
		if errors.Is(err, decision.ErrUnauthorized) || errors.Is(err, decision.ErrForbidden) {
			outcome = "deny"
		} else {
			outcome = "unavailable"
		}
	case len(results) != len(checks):
		outcome = "unavailable"
	default:
		for _, result := range results {
			if result != decision.Allow {
				outcome = "deny"
				break
			}
		}
	}
	a.metrics.ObservePDPCheck(op, outcome)

	if err != nil {
		finish(errors.New("pdp: authorization authority failed"))
	} else {
		finish(nil)
	}
	return results, rev, err
}
