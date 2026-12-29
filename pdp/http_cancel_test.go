package pdp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam/pdp"
	"github.com/fastabc/fastiam/pdp/decision"
)

type cancellingDecider struct {
	cancel context.CancelFunc
	calls  int
}

func (d *cancellingDecider) Check(context.Context, string, string, decision.CheckInput) (decision.CheckOutput, error) {
	d.calls++
	d.cancel()
	return decision.CheckOutput{Decision: decision.Allow, DecisionID: "fixture", EvaluatedRevision: 1}, nil
}

func (d *cancellingDecider) BatchCheck(ctx context.Context, uri, token string, checks []decision.CheckInput) ([]decision.CheckOutput, error) {
	out, err := d.Check(ctx, uri, token, checks[0])
	return []decision.CheckOutput{out}, err
}

func TestHTTPDeciderCancellation(t *testing.T) {
	const uri = "spiffe://example.test/edge"
	state := makeSPIFFEState(t, uri, time.Now().Add(time.Hour))
	q := decision.CheckInput{ScopeID: "root", Permission: "orders:item.read"}
	for _, route := range []string{"forward", "check", "batch-check"} {
		for _, point := range []string{"before", "during"} {
			t.Run(route+"/"+point, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				d := &cancellingDecider{cancel: cancel}
				h, err := pdp.NewHTTPHandler(d, pdp.WithForwardRoutes(decision.ForwardRoute{URI: uri, Method: "GET", Path: "/orders", Target: q}))
				if err != nil {
					t.Fatal(err)
				}
				body := `{"scope_id":"root","permission":"orders:item.read"}`
				method := "POST"
				if route == "batch-check" {
					body = `{"checks":[` + body + `]}`
				}
				if route == "forward" {
					method, body = "GET", ""
				}
				req := httptest.NewRequestWithContext(ctx, method, "/api/v1/pdp/"+route, strings.NewReader(body))
				req.TLS = state
				req.Header.Set("Authorization", "Bearer token")
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Forwarded-Method", "GET")
				req.Header.Set("X-Forwarded-Uri", "/orders")
				wantCalls := 1
				if point == "before" {
					cancel()
					wantCalls = 0
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusServiceUnavailable || d.calls != wantCalls || rec.Header().Get(pdp.DecisionIDHeader) != "" || rec.Body.Len() != 0 {
					t.Fatalf("status=%d calls=%d body=%q", rec.Code, d.calls, rec.Body)
				}
			})
		}
	}
}
