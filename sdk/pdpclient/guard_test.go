package pdpclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/fastabc/fastiam/api/gen/authzv1"
)

type stubChecker struct {
	resp    *pb.CheckResponse
	err     error
	panicIt bool
	block   <-chan struct{}
}

func (s stubChecker) Check(context.Context, string, *pb.CheckRequest) (*pb.CheckResponse, error) {
	if s.block != nil {
		<-s.block
	}
	if s.panicIt {
		panic("boom in shadow checker")
	}
	return s.resp, s.err
}

func TestGuardThreeModes(t *testing.T) {
	resolve := func(*http.Request) (*pb.CheckRequest, error) {
		return &pb.CheckRequest{ScopeId: "root", Permission: "app:doc.read", AtLeastRevision: 5}, nil
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	// Config validation failures.
	for _, bad := range []GuardOptions{
		{Mode: ModeLocal, Timeout: -time.Millisecond, Local: func(*http.Request) (bool, error) { return true, nil }},
		{Mode: "bogus"},
		{Mode: ModeLocal},
		{Mode: ModeShadow, Local: func(*http.Request) (bool, error) { return true, nil }},
		{Mode: ModeEnforce},
	} {
		if _, err := Guard(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Guard(%+v) expected ErrInvalid, got %v", bad.Mode, err)
		}
	}

	// ModeLocal: allow, deny, error.
	gLocal, err := Guard(GuardOptions{Mode: ModeLocal, Local: func(*http.Request) (bool, error) { return true, nil }})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	gLocal(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ModeLocal expected 200, got %d", rec.Code)
	}
	gLocalDeny, _ := Guard(GuardOptions{Mode: ModeLocal, Local: func(*http.Request) (bool, error) { return false, nil }})
	recD := httptest.NewRecorder()
	gLocalDeny(next).ServeHTTP(recD, httptest.NewRequest(http.MethodGet, "/", nil))
	if recD.Code != http.StatusForbidden {
		t.Fatalf("ModeLocal deny expected 403, got %d", recD.Code)
	}
	gLocalErr, _ := Guard(GuardOptions{Mode: ModeLocal, Local: func(*http.Request) (bool, error) { return false, errors.New("boom") }})
	recE := httptest.NewRecorder()
	gLocalErr(next).ServeHTTP(recE, httptest.NewRequest(http.MethodGet, "/", nil))
	if recE.Code != http.StatusServiceUnavailable {
		t.Fatalf("ModeLocal err expected 503, got %d", recE.Code)
	}

	// ModeShadow stays non-blocking on remote failure and emits ShadowEvent.
	var mu sync.Mutex
	done := make(chan ShadowEvent, 4)
	observe := func(ev ShadowEvent) {
		mu.Lock()
		select {
		case done <- ev:
		default:
		}
		mu.Unlock()
	}
	gShadow, err := Guard(GuardOptions{
		Mode:    ModeShadow,
		Client:  stubChecker{err: ErrUnavailable},
		Local:   func(*http.Request) (bool, error) { return true, nil },
		Resolve: resolve,
		Observe: observe,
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

	// ModeShadow recovers panics in background checker goroutine without crashing host.
	panicCh := make(chan ShadowEvent, 1)
	gPanic, err := Guard(GuardOptions{
		Mode:    ModeShadow,
		Client:  stubChecker{panicIt: true},
		Local:   func(*http.Request) (bool, error) { return true, nil },
		Resolve: resolve,
		Observe: func(ev ShadowEvent) { panicCh <- ev },
	})
	if err != nil {
		t.Fatal(err)
	}
	reqP := httptest.NewRequest(http.MethodGet, "/", nil)
	reqP.Header.Set("Authorization", "Bearer tok_1")
	recP := httptest.NewRecorder()
	gPanic(next).ServeHTTP(recP, reqP)
	if recP.Code != http.StatusOK {
		t.Fatalf("ModeShadow panic expected 200, got %d", recP.Code)
	}
	select {
	case ev := <-panicCh:
		if !ev.Unavailable {
			t.Fatalf("panic shadow event must mark Unavailable, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for panic shadow event")
	}

	// ModeEnforce: malformed Bearer returns 401 (never 503), extra spaces trimmed.
	gEnforce, _ := Guard(GuardOptions{
		Mode:           ModeEnforce,
		Client:         stubChecker{resp: &pb.CheckResponse{Decision: pb.Decision_DECISION_ALLOW, DecisionId: "dec_ok", EvaluatedRevision: 5}},
		Resolve:        resolve,
		DecisionHeader: "X-Custom-Decision",
	})
	reqBadTok := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBadTok.Header.Set("Authorization", "Bearer a,b")
	recBadTok := httptest.NewRecorder()
	gEnforce(next).ServeHTTP(recBadTok, reqBadTok)
	if recBadTok.Code != http.StatusUnauthorized {
		t.Fatalf("malformed bearer expected 401, got %d", recBadTok.Code)
	}

	reqSpaceTok := httptest.NewRequest(http.MethodGet, "/", nil)
	reqSpaceTok.Header.Set("Authorization", "  Bearer   tok_1  ")
	recSpaceTok := httptest.NewRecorder()
	gEnforce(next).ServeHTTP(recSpaceTok, reqSpaceTok)
	if recSpaceTok.Code != http.StatusOK || recSpaceTok.Header().Get("X-Custom-Decision") != "dec_ok" {
		t.Fatalf("trimmed bearer allow failed: code=%d header=%q", recSpaceTok.Code, recSpaceTok.Header().Get("X-Custom-Decision"))
	}

	// ModeEnforce deny returns 403 and emits decision header.
	gDeny, _ := Guard(GuardOptions{
		Mode:    ModeEnforce,
		Client:  stubChecker{resp: &pb.CheckResponse{Decision: pb.Decision_DECISION_DENY, DecisionId: "dec_deny", EvaluatedRevision: 5}},
		Resolve: resolve,
	})
	reqDeny := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDeny.Header.Set("Authorization", "Bearer tok_1")
	recDeny := httptest.NewRecorder()
	gDeny(next).ServeHTTP(recDeny, reqDeny)
	if recDeny.Code != http.StatusForbidden || recDeny.Header().Get(DefaultDecisionHeader) != "dec_deny" {
		t.Fatalf("ModeEnforce deny failed: code=%d header=%q", recDeny.Code, recDeny.Header().Get(DefaultDecisionHeader))
	}

	// ModeEnforce fails closed (503) on revision lag and 401 on ErrUnauthorized.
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

	gUnauth, _ := Guard(GuardOptions{
		Mode:    ModeEnforce,
		Client:  stubChecker{err: ErrUnauthorized},
		Resolve: resolve,
	})
	reqU := httptest.NewRequest(http.MethodGet, "/", nil)
	reqU.Header.Set("Authorization", "Bearer tok_1")
	recU := httptest.NewRecorder()
	gUnauth(next).ServeHTTP(recU, reqU)
	if recU.Code != http.StatusUnauthorized {
		t.Fatalf("ModeEnforce ErrUnauthorized expected 401, got %d", recU.Code)
	}
}

func TestShadowObserverNeverBlocksLocalRequest(t *testing.T) {
	released := make(chan struct{})
	defer close(released)
	started := make(chan struct{}, 64)
	var calls atomic.Int32
	middleware, err := Guard(GuardOptions{
		Mode:  ModeShadow,
		Local: func(*http.Request) (bool, error) { return true, nil },
		Resolve: func(*http.Request) (*pb.CheckRequest, error) {
			return &pb.CheckRequest{ScopeId: "root", Permission: "app:doc.read"}, nil
		},
		Client:  stubChecker{err: ErrUnavailable},
		Observe: func(ShadowEvent) { calls.Add(1); started <- struct{}{}; <-released },
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	request := func(bearer bool) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if bearer {
			r.Header.Set("Authorization", "Bearer test.token")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 16; i++ {
		if code := request(true); code != http.StatusOK {
			t.Fatalf("local code %d", code)
		}
	}
	for i := 0; i < 16; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("observer did not start")
		}
	}
	for _, valid := range []bool{false, true} {
		done := make(chan int, 1)
		go func() { done <- request(valid) }()
		select {
		case code := <-done:
			if code != http.StatusOK {
				t.Fatalf("local code %d", code)
			}
		case <-time.After(time.Second):
			t.Fatal("observation must not block local request")
		}
	}
	if got := calls.Load(); got != 16 {
		t.Fatalf("observer capacity exceeded: %d", got)
	}
}

type checkerFunc func(context.Context, string, *pb.CheckRequest) (*pb.CheckResponse, error)

func (f checkerFunc) Check(ctx context.Context, t string, q *pb.CheckRequest) (*pb.CheckResponse, error) {
	return f(ctx, t, q)
}

func TestGuardPreservesOriginalRevisionFloor(t *testing.T) {
	middleware, err := Guard(GuardOptions{
		Mode: ModeEnforce,
		Resolve: func(*http.Request) (*pb.CheckRequest, error) {
			return &pb.CheckRequest{ScopeId: "root", Permission: "app:doc.read", AtLeastRevision: 5}, nil
		},
		Client: checkerFunc(func(_ context.Context, _ string, q *pb.CheckRequest) (*pb.CheckResponse, error) {
			// An adapter may normalize its request copy; the original floor is binding.
			q.AtLeastRevision = 0
			return &pb.CheckResponse{Decision: pb.Decision_DECISION_DENY, DecisionId: "d", EvaluatedRevision: 2}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer test.token")
	w := httptest.NewRecorder()
	middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("stale decision forwarded") })).ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("original revision floor not preserved: %d", w.Code)
	}
}

func TestShadowObservationalCallbacksCannotReplaceLocalVerdict(t *testing.T) {
	for _, resolverPanic := range []bool{false, true} {
		name := "observer panic"
		if resolverPanic {
			name = "resolver panic"
		}
		t.Run(name, func(t *testing.T) {
			seen := make(chan ShadowEvent, 1)
			middleware, err := Guard(GuardOptions{
				Mode:  ModeShadow,
				Local: func(*http.Request) (bool, error) { return false, nil },
				Resolve: func(*http.Request) (*pb.CheckRequest, error) {
					if resolverPanic {
						panic("unavailable resolver")
					}
					return nil, ErrUnavailable
				},
				Client:  stubChecker{err: ErrUnavailable},
				Observe: func(event ShadowEvent) { seen <- event; panic("unavailable observer") },
			})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("Authorization", "Bearer test.token")
			w := httptest.NewRecorder()
			middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("local denial was not preserved") })).ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("local code %d", w.Code)
			}
			select {
			case event := <-seen:
				if event.LocalAllowed || !event.Unavailable {
					t.Fatalf("unexpected event %+v", event)
				}
			case <-time.After(time.Second):
				t.Fatal("missing unavailable event")
			}
		})
	}
}

type deadlineChecker struct {
	seenDeadline bool
	gotDur       time.Duration
}

func (d *deadlineChecker) Check(ctx context.Context, _ string, _ *pb.CheckRequest) (*pb.CheckResponse, error) {
	dl, ok := ctx.Deadline()
	d.seenDeadline = ok
	d.gotDur = time.Until(dl)
	return &pb.CheckResponse{Decision: pb.Decision_DECISION_ALLOW, DecisionId: "dec_1", EvaluatedRevision: 1}, nil
}

func TestGuardModeEnforceDefaultTimeoutIsTwoSeconds(t *testing.T) {
	chk := &deadlineChecker{}
	mw, err := Guard(GuardOptions{
		Mode: ModeEnforce,
		Resolve: func(*http.Request) (*pb.CheckRequest, error) {
			return &pb.CheckRequest{ScopeId: "root", Permission: "a:b.read"}, nil
		},
		Client: chk,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer test.token")
	w := httptest.NewRecorder()
	mw(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusOK) })).ServeHTTP(w, r)
	if w.Code != http.StatusOK || !chk.seenDeadline || chk.gotDur < 1500*time.Millisecond || chk.gotDur > 2500*time.Millisecond {
		t.Fatalf("ModeEnforce default timeout code=%d deadline=%v dur=%v", w.Code, chk.seenDeadline, chk.gotDur)
	}
}
