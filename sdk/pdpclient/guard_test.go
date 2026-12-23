package pdpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	pb "github.com/fastabc/fastiam/sdk/pdpclient/authzv1"
)

type stubChecker struct {
	resp *pb.CheckResponse
	err  error
}

func (s stubChecker) Check(context.Context, string, *pb.CheckRequest) (*pb.CheckResponse, error) {
	return s.resp, s.err
}

func TestGuardThreeModes(t *testing.T) {
	resolve := func(*http.Request) (*pb.CheckRequest, error) {
		return &pb.CheckRequest{ScopeId: "root", Permission: "app:doc.read", AtLeastRevision: 5}, nil
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	// ModeLocal allows based solely on Local.
	gLocal, err := Guard(GuardOptions{Mode: ModeLocal, Local: func(*http.Request) (bool, error) { return true, nil }})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	gLocal(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ModeLocal expected 200, got %d", rec.Code)
	}

	// ModeShadow stays non-blocking on remote failure and emits ShadowEvent.
	var mu sync.Mutex
	done := make(chan ShadowEvent, 1)
	gShadow, err := Guard(GuardOptions{
		Mode:    ModeShadow,
		Client:  stubChecker{err: ErrUnavailable},
		Local:   func(*http.Request) (bool, error) { return true, nil },
		Resolve: resolve,
		Observe: func(ev ShadowEvent) {
			mu.Lock()
			select {
			case done <- ev:
			default:
			}
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqS := httptest.NewRequest(http.MethodGet, "/", nil)
	reqS.Header.Set("Authorization", "Bearer tok_1")
	recS := httptest.NewRecorder()
	gShadow(next).ServeHTTP(recS, reqS)
	if recS.Code != http.StatusOK {
		t.Fatalf("ModeShadow must remain non-blocking, got %d", recS.Code)
	}
	select {
	case ev := <-done:
		if !ev.LocalAllowed || !ev.Unavailable {
			t.Fatalf("unexpected shadow event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for shadow event")
	}

	// ModeEnforce fails closed (503) on revision lag and emits X-FastIAM-Decision-ID on allow.
	gLag, _ := Guard(GuardOptions{
		Mode:    ModeEnforce,
		Client:  stubChecker{resp: &pb.CheckResponse{Decision: pb.Decision_DECISION_ALLOW, DecisionId: "dec_1", EvaluatedRevision: 3}},
		Resolve: resolve,
	})
	reqL := httptest.NewRequest(http.MethodGet, "/", nil)
	reqL.Header.Set("Authorization", "Bearer tok_1")
	recL := httptest.NewRecorder()
	gLag(next).ServeHTTP(recL, reqL)
	if recL.Code != http.StatusServiceUnavailable {
		t.Fatalf("ModeEnforce revision lag expected 503, got %d", recL.Code)
	}

	gAllow, _ := Guard(GuardOptions{
		Mode:    ModeEnforce,
		Client:  stubChecker{resp: &pb.CheckResponse{Decision: pb.Decision_DECISION_ALLOW, DecisionId: "dec_ok", EvaluatedRevision: 5}},
		Resolve: resolve,
	})
	reqA := httptest.NewRequest(http.MethodGet, "/", nil)
	reqA.Header.Set("Authorization", "Bearer tok_1")
	recA := httptest.NewRecorder()
	gAllow(next).ServeHTTP(recA, reqA)
	if recA.Code != http.StatusOK || recA.Header().Get(DefaultDecisionHeader) != "dec_ok" {
		t.Fatalf("ModeEnforce allow failed: code=%d header=%q", recA.Code, recA.Header().Get(DefaultDecisionHeader))
	}
}
