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

func classifyOutputsOutcome(outputs []decision.CheckOutput, wantLen int, err error) string {
	switch {
	case err != nil:
		if errors.Is(err, decision.ErrUnauthorized) || errors.Is(err, decision.ErrForbidden) {
			return "deny"
		}
		return "unavailable"
	case len(outputs) != wantLen || wantLen == 0:
		return "unavailable"
	default:
		outcome := "allow"
		for i := range outputs {
			switch outputs[i].Decision {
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

func classifySingleOutcome(verdict decision.Decision, err error) string {
	switch {
	case err != nil:
		if errors.Is(err, decision.ErrUnauthorized) || errors.Is(err, decision.ErrForbidden) {
			return "deny"
		}
		return "unavailable"
	case verdict == decision.Allow:
		return "allow"
	case verdict == decision.Deny:
		return "deny"
	default:
		return "unavailable"
	}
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
	outcome := classifySingleOutcome(out.Decision, err)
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
	outcome := classifyOutputsOutcome(outs, len(checks), err)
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
