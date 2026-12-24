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
// At least one of metrics or tracer must be non-nil.
func ObserveAuthority(next decision.Authority, metrics MetricsObserver, tracer SpanStarter) (decision.Authority, error) {
	if next == nil || (metrics == nil && tracer == nil) {
		return nil, errors.New("pdp: missing authority or observer")
	}
	return &observedAuthority{next: next, metrics: metrics, tracer: tracer}, nil
}

type observedDecider struct {
	next    decision.Decider
	metrics MetricsObserver
	tracer  SpanStarter
}

// ObserveDecider instruments a PDP Decider AFTER revision-floor and verdict validation,
// ensuring stale-revision rejections are accurately reported as "unavailable" rather than "allow".
func ObserveDecider(next decision.Decider, metrics MetricsObserver, tracer SpanStarter) (decision.Decider, error) {
	if next == nil || (metrics == nil && tracer == nil) {
		return nil, errors.New("pdp: missing decider or observer")
	}
	return &observedDecider{next: next, metrics: metrics, tracer: tracer}, nil
}

func classifyDecisionOutcome(verdicts []decision.Decision, wantLen int, err error) string {
	switch {
	case err != nil:
		if errors.Is(err, decision.ErrUnauthorized) || errors.Is(err, decision.ErrForbidden) {
			return "deny"
		}
		return "unavailable"
	case len(verdicts) != wantLen || wantLen == 0:
		return "unavailable"
	default:
		outcome := "allow"
		for _, v := range verdicts {
			switch v {
			case decision.Allow:
			case decision.Deny:
				outcome = "deny"
			default:
				return "unavailable"
			}
		}
		return outcome
	}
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
	outcome := classifyDecisionOutcome(results, len(checks), err)
	if a.metrics != nil {
		a.metrics.ObservePDPCheck(op, outcome)
	}
	if err != nil {
		finish(errors.New("pdp: authorization authority failed"))
	} else {
		finish(nil)
	}
	return results, rev, err
}

func (d *observedDecider) Check(ctx context.Context, clientURI, token string, in decision.CheckInput) (decision.CheckOutput, error) {
	finish := func(error) {}
	if d.tracer != nil {
		nextCtx, end := d.tracer.Start(ctx, "pdp.check")
		if nextCtx != nil {
			ctx = nextCtx
		}
		if end != nil {
			finish = end
		}
	}
	out, err := d.next.Check(ctx, clientURI, token, in)
	outcome := classifyDecisionOutcome([]decision.Decision{out.Decision}, 1, err)
	if d.metrics != nil {
		d.metrics.ObservePDPCheck("check", outcome)
	}
	if err != nil {
		finish(errors.New("pdp: authorization check failed"))
	} else {
		finish(nil)
	}
	return out, err
}

func (d *observedDecider) BatchCheck(ctx context.Context, clientURI, token string, checks []decision.CheckInput) ([]decision.CheckOutput, error) {
	op := "check"
	if len(checks) > 1 {
		op = "batch_check"
	}
	finish := func(error) {}
	if d.tracer != nil {
		nextCtx, end := d.tracer.Start(ctx, "pdp."+op)
		if nextCtx != nil {
			ctx = nextCtx
		}
		if end != nil {
			finish = end
		}
	}
	outs, err := d.next.BatchCheck(ctx, clientURI, token, checks)
	verdicts := make([]decision.Decision, len(outs))
	for i, o := range outs {
		verdicts[i] = o.Decision
	}
	outcome := classifyDecisionOutcome(verdicts, len(checks), err)
	if d.metrics != nil {
		d.metrics.ObservePDPCheck(op, outcome)
	}
	if err != nil {
		finish(errors.New("pdp: authorization batch check failed"))
	} else {
		finish(nil)
	}
	return outs, err
}
