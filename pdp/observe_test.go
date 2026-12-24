package pdp_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/fastabc/fastiam/pdp"
	"github.com/fastabc/fastiam/pdp/decision"
)

type spyMetrics struct {
	mu      sync.Mutex
	records [][2]string
}

func (m *spyMetrics) ObservePDPCheck(op, outcome string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = append(m.records, [2]string{op, outcome})
}

func (m *spyMetrics) last() [2]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.records) == 0 {
		return [2]string{}
	}
	return m.records[len(m.records)-1]
}

type spySpan struct {
	name string
	err  error
}

type spyTracer struct {
	mu    sync.Mutex
	spans []spySpan
}

func (tr *spyTracer) Start(ctx context.Context, name string) (context.Context, func(error)) {
	return ctx, func(err error) {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		tr.spans = append(tr.spans, spySpan{name: name, err: err})
	}
}

func (tr *spyTracer) last() spySpan {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.spans) == 0 {
		return spySpan{}
	}
	return tr.spans[len(tr.spans)-1]
}

type stubAuthority struct {
	decisions []decision.Decision
	rev       int64
	err       error
}

func (s stubAuthority) Evaluate(context.Context, string, string, []decision.CheckInput) ([]decision.Decision, int64, error) {
	return s.decisions, s.rev, s.err
}

func TestObserveAuthorityAndDeciderOutcomes(t *testing.T) {
	ctx := context.Background()
	const uri = "spiffe://example.test/ns/gw/sa/edge"
	in := decision.CheckInput{ScopeID: "root", Permission: "app:doc.read"}

	// Validation: nil target or both observers nil must fail.
	if _, err := pdp.ObserveAuthority(nil, &spyMetrics{}, nil); err == nil {
		t.Fatal("ObserveAuthority accepted nil next")
	}
	if _, err := pdp.ObserveAuthority(stubAuthority{}, nil, nil); err == nil {
		t.Fatal("ObserveAuthority accepted nil metrics and nil tracer")
	}
	if _, err := pdp.ObserveDecider(nil, &spyMetrics{}, nil); err == nil {
		t.Fatal("ObserveDecider accepted nil next")
	}
	if _, err := pdp.ObserveDecider(&pdp.DecisionService{}, nil, nil); err == nil {
		t.Fatal("ObserveDecider accepted nil metrics and nil tracer")
	}

	// Tracer-only and metrics-only constructors both succeed.
	if _, err := pdp.ObserveAuthority(stubAuthority{}, nil, &spyTracer{}); err != nil {
		t.Fatalf("tracer-only ObserveAuthority failed: %v", err)
	}
	if _, err := pdp.ObserveAuthority(stubAuthority{}, &spyMetrics{}, nil); err != nil {
		t.Fatalf("metrics-only ObserveAuthority failed: %v", err)
	}

	// Outcome classification matrix on ObserveAuthority.
	for _, tc := range []struct {
		name        string
		auth        stubAuthority
		checks      []decision.CheckInput
		wantOp      string
		wantOutcome string
		wantSpanErr bool
	}{
		{"single_allow", stubAuthority{decisions: []decision.Decision{decision.Allow}, rev: 5}, []decision.CheckInput{in}, "check", "allow", false},
		{"single_deny", stubAuthority{decisions: []decision.Decision{decision.Deny}, rev: 5}, []decision.CheckInput{in}, "check", "deny", false},
		{"batch_mixed_deny", stubAuthority{decisions: []decision.Decision{decision.Allow, decision.Deny}, rev: 5}, []decision.CheckInput{in, in}, "batch_check", "deny", false},
		{"empty_decision_unavailable", stubAuthority{decisions: []decision.Decision{""}, rev: 5}, []decision.CheckInput{in}, "check", "unavailable", false},
		{"mismatched_len_unavailable", stubAuthority{decisions: []decision.Decision{decision.Allow}, rev: 5}, []decision.CheckInput{in, in}, "batch_check", "unavailable", false},
		{"unauth_err_is_deny", stubAuthority{err: decision.ErrUnauthorized}, []decision.CheckInput{in}, "check", "deny", true},
		{"forbidden_err_is_deny", stubAuthority{err: decision.ErrForbidden}, []decision.CheckInput{in}, "check", "deny", true},
		{"store_err_is_unavailable", stubAuthority{err: errors.New("db down")}, []decision.CheckInput{in}, "check", "unavailable", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metrics := &spyMetrics{}
			tracer := &spyTracer{}
			obs, err := pdp.ObserveAuthority(tc.auth, metrics, tracer)
			if err != nil {
				t.Fatal(err)
			}
			_, _, _ = obs.Evaluate(ctx, uri, "tok", tc.checks)
			if got := metrics.last(); got != [2]string{tc.wantOp, tc.wantOutcome} {
				t.Fatalf("metrics = %v, want [%s %s]", got, tc.wantOp, tc.wantOutcome)
			}
			sp := tracer.last()
			if sp.name != "pdp."+tc.wantOp || (sp.err != nil) != tc.wantSpanErr {
				t.Fatalf("span = %+v, want name=pdp.%s err=%v", sp, tc.wantOp, tc.wantSpanErr)
			}
		})
	}

	// ObserveDecider reports stale-revision rejection as "unavailable", NEVER "allow" (F-ROB-01).
	svc, err := pdp.New(stubAuthority{decisions: []decision.Decision{decision.Allow}, rev: 3})
	if err != nil {
		t.Fatal(err)
	}
	metrics := &spyMetrics{}
	tracer := &spyTracer{}
	decider, err := pdp.ObserveDecider(svc, metrics, tracer)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := decider.Check(ctx, uri, "tok", decision.CheckInput{ScopeID: "root", Permission: "app:doc.read", AtLeastRevision: 10}); !errors.Is(err, decision.ErrUnavailable) {
		t.Fatalf("stale revision check err = %v, want ErrUnavailable", err)
	}
	if got := metrics.last(); got != [2]string{"check", "unavailable"} {
		t.Fatalf("stale revision must report unavailable, got %v", got)
	}
	if sp := tracer.last(); sp.name != "pdp.check" || sp.err == nil {
		t.Fatalf("stale revision span = %+v", sp)
	}

	// Fresh revision Check & BatchCheck report "allow" and "batch_check".
	out, err := decider.Check(ctx, uri, "tok", decision.CheckInput{ScopeID: "root", Permission: "app:doc.read", AtLeastRevision: 3})
	if err != nil || out.Decision != decision.Allow {
		t.Fatalf("fresh check failed: %+v err=%v", out, err)
	}
	if got := metrics.last(); got != [2]string{"check", "allow"} {
		t.Fatalf("fresh check metrics = %v", got)
	}

	batchSvc, err := pdp.New(stubAuthority{decisions: []decision.Decision{decision.Allow, decision.Allow}, rev: 5})
	if err != nil {
		t.Fatal(err)
	}
	batchDecider, err := pdp.ObserveDecider(batchSvc, metrics, tracer)
	if err != nil {
		t.Fatal(err)
	}
	outs, err := batchDecider.BatchCheck(ctx, uri, "tok", []decision.CheckInput{in, in})
	if err != nil || len(outs) != 2 {
		t.Fatalf("batch check failed: %+v err=%v", outs, err)
	}
	if got := metrics.last(); got != [2]string{"batch_check", "allow"} {
		t.Fatalf("batch check metrics = %v", got)
	}
	if sp := tracer.last(); sp.name != "pdp.batch_check" || sp.err != nil {
		t.Fatalf("batch check span = %+v", sp)
	}
}
